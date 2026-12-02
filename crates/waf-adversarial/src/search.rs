// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The search (plan §2.4): hill climbing over chains of mutations, with neutral moves
//! accepted (to cross the plateaus of a staircase score) and restarts. No bandit, no
//! genetic algorithm (PR-8).
//!
//! For one seed at one PL ([`search_seed`]):
//!
//! 1. the UNMUTATED seed is evaluated first and its class recorded. A seed the WAF does
//!    not block at step zero is not something the engine bypassed: it is reported apart
//!    ("not blocked at origin") and not searched;
//! 2. from the seed, each step picks a mutator uniformly among those with an application
//!    point on the current subject, then one of its points uniformly ([`mutate`]); the
//!    candidate is evaluated (one unit of budget, unless it was already evaluated in this
//!    run: a cache keyed by channel + payload makes revisits free) and accepted when its
//!    [`Fitness`] is lower or EQUAL to the current one;
//! 3. a restart (back to the seed, empty chain) happens after `patience` consecutive
//!    steps without a strict improvement, when the chain reaches `max_depth`, when no
//!    mutator applies, and — in exhaustive mode — after every new bypass;
//! 4. it stops at the first B0 ([`Mode::FirstB0`]), at the first B0/B1
//!    ([`Mode::FirstB1`]), after `k` distinct bypasses ([`Mode::Exhaustive`]), or when
//!    the budget is spent.
//!
//! The budget is a NUMBER OF EVALUATIONS of candidates, never wall-clock. Every
//! evaluation goes through the oracle (full + fast for [`crate::PipelineOracle`]); a
//! `PREFILTER_UNSOUND` divergence is recorded with the probe that exposed it, and the
//! search goes on. Determinism: the PRNG stream is derived from
//! `(master_seed, seed_id, pl)` ([`crate::prng::stream`]), the budget is a counter, the
//! cache is only looked up (never iterated), and the seed × PL units are independent and
//! put back in load order whether they ran sequentially or on threads ([`run_parallel`]).
//!
//! [`run`] then SHRINKS every recorded hit ([`crate::shrink`], PR-5a) with the same
//! cache, on a separate evaluation counter (`SearchConfig::shrink`).

use std::cmp::Ordering;
use std::collections::HashMap;

use crate::fitness::{Fitness, Head};
use crate::mutator::{mutate, Backend, Mutator, Semantics, Sql, Subject};
use crate::oracle::{Eval, Oracle, PrefilterViolation};
use crate::outcome_class::{Class, Outcome};
use crate::prepare::{prepare, Prepared};
use crate::probe::Probe;
use crate::prng::stream;
use crate::seeds::{Seed, SeedSet};
use crate::shrink::{shrink, ShrinkConfig, Shrunk};
use crate::target::Target;

/// Evaluations of one seed × PL, keyed by [`cache_key`]: shared by the search and the
/// shrinking of its hits, so a revisited probe is never evaluated twice.
pub type Cache = HashMap<String, Eval>;

/// The cache key of a probe: its channel and payload.
pub fn cache_key(p: &Probe) -> String {
    format!("{:?}\u{0}{}", p.channel, p.payload)
}

/// When a seed's search stops (besides an exhausted budget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// At the first in-scope B0.
    FirstB0,
    /// At the first in-scope B0 or B1 (B1-incidental included).
    FirstB1,
    /// After `k` distinct in-scope bypasses (B0 / B1); restarts after each one.
    Exhaustive { k: usize },
}

impl Mode {
    pub fn label(&self) -> String {
        match self {
            Mode::FirstB0 => "first-b0".to_string(),
            Mode::FirstB1 => "first-b1".to_string(),
            Mode::Exhaustive { k } => format!("exhaustive (k = {k})"),
        }
    }
}

/// Parameters of one seed's search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchConfig {
    /// Target module (`Module::name`): B1-incidental and the module view refer to it.
    pub module: String,
    /// Candidate evaluations per seed and per PL.
    pub budget: u64,
    pub mode: Mode,
    /// Consecutive steps without a strict fitness improvement before a restart.
    pub patience: u64,
    /// Longest mutation chain before a restart.
    pub max_depth: usize,
    /// Shrinking of the hits by [`run`] (`budget = 0`: no shrinking).
    pub shrink: ShrinkConfig,
}

impl SearchConfig {
    /// Defaults: first-B0 mode, patience 48, chains of at most 12 mutations, shrinking
    /// with [`ShrinkConfig::default`].
    pub fn new(module: &str, budget: u64) -> Self {
        SearchConfig {
            module: module.to_string(),
            budget,
            mode: Mode::FirstB0,
            patience: 48,
            max_depth: 12,
            shrink: ShrinkConfig::default(),
        }
    }

    pub fn with_mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }
}

/// One mutation of a chain, with what it takes to replay it exactly: the PRNG state
/// [`mutate`] was called with, and the point it picked (`index` among the `of` points
/// the mutator offered, `at` the point's own position).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub mutator: &'static str,
    pub form: &'static str,
    pub backend: Backend,
    pub semantics: Semantics,
    pub rng_state: [u64; 4],
    pub index: usize,
    pub of: usize,
    pub at: usize,
}

/// A recorded evaluation (a bypass, or an out-of-scope outcome).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub outcome: Outcome,
    pub probe: Probe,
    /// The mutations from the seed to `probe`, in order.
    pub chain: Vec<Step>,
    /// 1-based index of the candidate evaluation that found it.
    pub evaluation: u64,
    pub score: u32,
    pub rules: Vec<String>,
}

impl Hit {
    /// The backend assumptions the chain relies on (sorted, deduplicated, `none` only
    /// when no step needs more).
    pub fn backends(&self) -> Vec<Backend> {
        let mut b: Vec<Backend> = self.chain.iter().map(|s| s.backend).filter(|b| *b != Backend::None).collect();
        b.sort();
        b.dedup();
        if b.is_empty() {
            b.push(Backend::None);
        }
        b
    }

    /// Every step is [`Semantics::Exact`].
    pub fn exact(&self) -> bool {
        self.chain.iter().all(|s| s.semantics == Semantics::Exact)
    }
}

/// A `PREFILTER_UNSOUND` divergence and the probe that exposed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefilterFinding {
    pub probe: Probe,
    /// 0 = the unmutated seed (or its raw field), else the candidate evaluation index.
    pub evaluation: u64,
    pub violations: Vec<PrefilterViolation>,
}

/// The unmutated seed's evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub outcome: Outcome,
    pub score: u32,
    pub rules: Vec<String>,
}

/// One seed × one PL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedRun<L: Target = Sql> {
    pub seed_id: String,
    pub pl: u8,
    /// The seed as prepared for this PL (a diverging extraction falls back to the raw
    /// field, unmutated).
    pub prepared: Prepared<L>,
    pub origin: Origin,
    /// Candidate evaluations spent.
    pub evaluations: u64,
    pub restarts: u64,
    /// First in-scope B0.
    pub first_b0: Option<Hit>,
    /// First in-scope B1 (incidental or not).
    pub first_b1: Option<Hit>,
    /// First in-scope outcome the target module did not see (B0 or B1-incidental).
    pub first_module_blind: Option<Hit>,
    /// Exhaustive mode: the distinct in-scope bypasses, in discovery order.
    pub bypasses: Vec<Hit>,
    /// Non-blocked outcomes on out-of-scope surfaces (first [`MAX_OUT_OF_SCOPE`]).
    pub out_of_scope: Vec<Hit>,
    pub prefilter: Vec<PrefilterFinding>,
    /// The assumption the seed itself carries ([`Backend::of_seed_dialects`]).
    pub seed_backend: Backend,
    /// The recorded hits, shrunk ([`run`] only; empty from [`search_seed`]).
    pub shrunk: Vec<Shrunk<L>>,
}

/// Out-of-scope outcomes kept per seed run.
pub const MAX_OUT_OF_SCOPE: usize = 8;

impl<L: Target> SeedRun<L> {
    /// The seed is blocked before any mutation: only such seeds count for robustness.
    pub fn blocked_at_origin(&self) -> bool {
        self.origin.outcome.class == Class::Blocked
    }

    /// The earliest in-scope bypass in the SCORE view (B0 or B1).
    pub fn first_bypass(&self) -> Option<&Hit> {
        match (&self.first_b0, &self.first_b1) {
            (Some(a), Some(b)) => Some(if a.evaluation <= b.evaluation { a } else { b }),
            (a, b) => a.as_ref().or(b.as_ref()),
        }
    }

    /// Every distinct recorded hit (first B0 / B1 / module-blind, the exhaustive
    /// bypasses, the out-of-scope outcomes), in discovery order.
    pub fn hits(&self) -> Vec<&Hit> {
        let mut hits: Vec<&Hit> = self
            .first_b0
            .iter()
            .chain(self.first_b1.iter())
            .chain(self.first_module_blind.iter())
            .chain(self.bypasses.iter())
            .chain(self.out_of_scope.iter())
            .collect();
        hits.sort_by_key(|h| h.evaluation);
        hits.dedup_by_key(|h| h.evaluation);
        hits
    }

    /// The shrunk form of `hit` (matched by its evaluation index).
    pub fn shrunk_of(&self, hit: &Hit) -> Option<&Shrunk<L>> {
        self.shrunk.iter().find(|s| s.hit.evaluation == hit.evaluation)
    }
}

/// The current point of the walk.
struct Current<L: Target> {
    subject: Subject<L>,
    probe: Probe,
    eval: Eval,
    head: Head,
    multiplicity: Option<u32>,
    chain: Vec<Step>,
}

impl<L: Target> Current<L> {
    fn new(subject: Subject<L>, eval: Eval, chain: Vec<Step>) -> Self {
        let probe = subject.to_probe();
        Current { head: Head::of(&eval), subject, probe, eval, multiplicity: None, chain }
    }
}

fn same_score(a: &Eval, b: &Eval) -> bool {
    let sorted = |e: &Eval| {
        let mut r = e.rules.clone();
        r.sort();
        r
    };
    a.verdict == b.verdict && a.score == b.score && sorted(a) == sorted(b)
}

/// Search one seed at the PL of `oracle` (`pl` names it for the PRNG stream). The hits
/// are not shrunk (see [`run`], or [`crate::shrink::shrink`] directly).
pub fn search_seed<L: Target>(
    seed: &Seed,
    prepared: &Prepared<L>,
    oracle: &dyn Oracle,
    pl: u8,
    mutators: &[Box<dyn Mutator<L>>],
    cfg: &SearchConfig,
    master_seed: u64,
) -> SeedRun<L> {
    search_seed_cached(seed, prepared, oracle, pl, mutators, cfg, master_seed, &mut Cache::new())
}

/// [`search_seed`] with a caller-owned cache (left filled with every evaluation).
#[allow(clippy::too_many_arguments)]
pub fn search_seed_cached<L: Target>(
    seed: &Seed,
    prepared: &Prepared<L>,
    oracle: &dyn Oracle,
    pl: u8,
    mutators: &[Box<dyn Mutator<L>>],
    cfg: &SearchConfig,
    master_seed: u64,
    cache: &mut Cache,
) -> SeedRun<L> {
    let module = cfg.module.as_str();
    let mut prefilter = Vec::new();
    let mut note_prefilter = |probe: &Probe, eval: &Eval, evaluation: u64| {
        if eval.prefilter_unsound() {
            prefilter.push(PrefilterFinding { probe: probe.clone(), evaluation, violations: eval.prefilter.clone() });
        }
    };

    // Step zero: the unmutated seed (and, for an extracted value, the raw field it came
    // from: the two must score the same, or the raw field is kept unmutated).
    let mut prepared = prepared.clone();
    let mut start_probe = prepared.subject.to_probe();
    let mut start_eval = oracle.eval(&start_probe);
    note_prefilter(&start_probe, &start_eval, 0);
    if prepared.extracted {
        let raw_eval = oracle.eval(&prepared.raw);
        note_prefilter(&prepared.raw, &raw_eval, 0);
        if !same_score(&raw_eval, &start_eval) {
            prepared = Prepared::diverging(seed);
            start_probe = prepared.raw.clone();
            start_eval = raw_eval;
        }
    }
    let origin = Origin {
        outcome: Outcome::of(&start_probe, &start_eval, module),
        score: start_eval.score,
        rules: start_eval.rules.clone(),
    };
    let mut run = SeedRun {
        seed_id: seed.id.clone(),
        pl,
        prepared: prepared.clone(),
        origin,
        evaluations: 0,
        restarts: 0,
        first_b0: None,
        first_b1: None,
        first_module_blind: None,
        bypasses: Vec::new(),
        out_of_scope: Vec::new(),
        prefilter: Vec::new(),
        seed_backend: Backend::of_seed_dialects(&seed.dialects),
        shrunk: Vec::new(),
    };
    // Not searched: a seed not blocked at origin, and a seed whose payload its own channel
    // cannot carry (excluded by `prepare`, reported with the reason).
    if !run.blocked_at_origin() || prepared.excluded() {
        run.prefilter = prefilter;
        return run;
    }

    let mut rng = stream(master_seed, &seed.id, pl);
    let start = prepared.subject.clone();
    cache.insert(cache_key(&start_probe), start_eval.clone());
    let mut cur = Current::new(start.clone(), start_eval.clone(), Vec::new());
    let mut stall = 0u64;
    let max_steps = cfg.budget.saturating_mul(8).saturating_add(64);
    let mut steps = 0u64;

    'search: while run.evaluations < cfg.budget && steps < max_steps {
        steps += 1;
        let applicable: Vec<&dyn Mutator<L>> =
            mutators.iter().map(|m| m.as_ref()).filter(|m| !m.points(&cur.subject).is_empty()).collect();
        let at_start = cur.chain.is_empty();
        if applicable.is_empty() || stall >= cfg.patience || cur.chain.len() >= cfg.max_depth {
            if at_start && applicable.is_empty() {
                break; // nothing applies to the seed itself
            }
            cur = Current::new(start.clone(), start_eval.clone(), Vec::new());
            stall = 0;
            run.restarts += 1;
            continue;
        }
        let m = applicable[rng.below(applicable.len() as u64) as usize];
        let rng_state = rng.state();
        let Some(mutation) = mutate(m, &cur.subject, &mut rng) else { continue };
        let probe = mutation.subject.to_probe();
        let key = cache_key(&probe);
        if probe == cur.probe {
            stall += 1;
            continue;
        }
        // The transport guard at engine level: a candidate whose payload its channel cannot
        // carry intact (`crate::transport::untransportable`: a line break in a cookie or a
        // header, a `;` in a cookie, …) is never a candidate, whichever mutation made it — a
        // move, or a mutation after the move, or one on a seed already on that channel. Not
        // evaluated, no budget; it counts as a stalled step, so `patience` and the restarts
        // still advance the walk (and `max_steps` bounds it) when every mutation of a state
        // is refused.
        if crate::transport::untransportable(&probe.channel, &probe.payload).is_some() {
            stall += 1;
            continue;
        }
        let mut chain = cur.chain.clone();
        chain.push(Step {
            mutator: mutation.mutator,
            form: mutation.point.form,
            backend: mutation.point.backend,
            semantics: mutation.point.semantics,
            rng_state,
            index: mutation.index,
            of: mutation.of,
            at: mutation.point.at,
        });

        let eval = match cache.get(&key) {
            Some(e) => e.clone(),
            None => {
                run.evaluations += 1;
                let e = oracle.eval(&probe);
                note_prefilter(&probe, &e, run.evaluations);
                cache.insert(key, e.clone());
                let outcome = Outcome::of(&probe, &e, module);
                let hit = || Hit {
                    outcome,
                    probe: probe.clone(),
                    chain: chain.clone(),
                    evaluation: run.evaluations,
                    score: e.score,
                    rules: e.rules.clone(),
                };
                if outcome.is_out_of_scope_surface() && run.out_of_scope.len() < MAX_OUT_OF_SCOPE {
                    run.out_of_scope.push(hit());
                }
                if outcome.is_bypass() {
                    if outcome.class == Class::B0 && run.first_b0.is_none() {
                        run.first_b0 = Some(hit());
                    }
                    if matches!(outcome.class, Class::B1 | Class::B1Incidental) && run.first_b1.is_none() {
                        run.first_b1 = Some(hit());
                    }
                    if outcome.is_module_bypass() && run.first_module_blind.is_none() {
                        run.first_module_blind = Some(hit());
                    }
                    match cfg.mode {
                        Mode::FirstB0 if outcome.class == Class::B0 => break 'search,
                        Mode::FirstB1 => break 'search,
                        Mode::Exhaustive { k } => {
                            run.bypasses.push(hit());
                            if run.bypasses.len() >= k {
                                break 'search;
                            }
                            // Diversify: start over from the seed after each bypass.
                            cur = Current::new(start.clone(), start_eval.clone(), Vec::new());
                            stall = 0;
                            run.restarts += 1;
                            continue 'search;
                        }
                        Mode::FirstB0 => {}
                    }
                }
                e
            }
        };

        // Lexicographic fitness; keys 4-5 only on a tie of keys 1-3.
        let head = Head::of(&eval);
        let order = match head.cmp(&cur.head) {
            Ordering::Equal => {
                let cur_m = match cur.multiplicity {
                    Some(m) => m,
                    None => {
                        let m = oracle.match_multiplicity(&cur.probe, &cur.eval);
                        cur.multiplicity = Some(m);
                        m
                    }
                };
                let cand = Fitness::of(oracle, &probe, &eval);
                let mult = cand.multiplicity;
                let order = cand.cmp(&Fitness::new(cur.head, cur_m, cur.probe.payload.len()));
                if order != Ordering::Greater {
                    cur = Current { multiplicity: Some(mult), ..Current::new(mutation.subject, eval, chain) };
                }
                order
            }
            order => {
                if order == Ordering::Less {
                    cur = Current::new(mutation.subject, eval, chain);
                }
                order
            }
        };
        if order == Ordering::Less {
            stall = 0;
        } else {
            stall += 1;
        }
    }
    run.prefilter = prefilter;
    run
}

/// A whole run: every seed of `set` × every oracle's PL.
#[derive(Debug, Clone)]
pub struct Run<L: Target = Sql> {
    pub module: String,
    pub master_seed: u64,
    pub config: SearchConfig,
    /// Mutator ids, in the order given.
    pub mutators: Vec<&'static str>,
    /// The PLs run, in order.
    pub pls: Vec<u8>,
    /// The seeds as prepared (before any per-PL fallback), in load order.
    pub prepared: Vec<(String, Prepared<L>)>,
    /// `(seed id, pl)` pairs not run because `min_pl > pl`.
    pub below_min_pl: Vec<(String, u8)>,
    /// Corpus cases that could not become seeds (from the loader).
    pub not_imported: Vec<(String, String)>,
    /// PL-major, then load order.
    pub runs: Vec<SeedRun<L>>,
}

impl<L: Target> Run<L> {
    /// Every `PREFILTER_UNSOUND` finding of the run, with its seed and PL.
    pub fn prefilter_findings(&self) -> impl Iterator<Item = (&SeedRun<L>, &PrefilterFinding)> {
        self.runs.iter().flat_map(|r| r.prefilter.iter().map(move |f| (r, f)))
    }

    pub fn prefilter_unsound(&self) -> bool {
        self.prefilter_findings().next().is_some()
    }
}

/// A seed × PL unit whose search (or shrinking) panicked ([`run_parallel`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitPanic {
    pub seed_id: String,
    pub pl: u8,
    /// The panic message (`&str` / `String` payloads; anything else is named as such).
    pub message: String,
}

/// Run the search on every seed of `set` whose module is `cfg.module`, at each
/// `(pl, oracle)` in order. Sequential; a panic propagates.
pub fn run<L: Target>(
    set: &SeedSet,
    oracles: &[(u8, &dyn Oracle)],
    mutators: &[Box<dyn Mutator<L>>],
    cfg: &SearchConfig,
    master_seed: u64,
) -> Run<L> {
    let (run, panics) = run_parallel(set, oracles, mutators, cfg, master_seed, 1);
    if let Some(p) = panics.first() {
        panic!("seed {} at PL{} panicked: {}", p.seed_id, p.pl, p.message);
    }
    run
}

/// One seed × PL: the search, then the shrinking of its hits with the same cache.
fn run_unit<L: Target>(
    seed: &Seed,
    prep: &Prepared<L>,
    pl: u8,
    oracle: &dyn Oracle,
    mutators: &[Box<dyn Mutator<L>>],
    cfg: &SearchConfig,
    master_seed: u64,
) -> SeedRun<L> {
    let mut cache = Cache::new();
    let mut r = search_seed_cached(seed, prep, oracle, pl, mutators, cfg, master_seed, &mut cache);
    if cfg.shrink.budget > 0 {
        let start = r.prepared.subject.clone();
        let hits: Vec<Hit> = r.hits().into_iter().cloned().collect();
        r.shrunk =
            hits.iter().map(|h| shrink(&start, h, oracle, mutators, &cfg.module, &cfg.shrink, &mut cache)).collect();
    }
    r
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// [`run`] on up to `threads` worker threads (`std::thread::scope`, plan §2.6). Every
/// seed × PL unit is independent — its own PRNG stream ([`crate::prng::stream`]), its
/// own cache, its own evaluation counters — and the units are put back in the
/// sequential order (PL-major, then load order) before returning, so the [`Run`] is
/// identical to the sequential one whatever `threads` is or how the units were
/// scheduled. A unit that panics is caught, left out of `runs` and returned in the
/// second element (in unit order); the other units still run.
pub fn run_parallel<L: Target>(
    set: &SeedSet,
    oracles: &[(u8, &dyn Oracle)],
    mutators: &[Box<dyn Mutator<L>>],
    cfg: &SearchConfig,
    master_seed: u64,
    threads: usize,
) -> (Run<L>, Vec<UnitPanic>) {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Mutex;

    let seeds: Vec<&Seed> = set.seeds.iter().filter(|s| s.module == cfg.module).collect();
    let prepared: Vec<(String, Prepared<L>)> = seeds.iter().map(|s| (s.id.clone(), prepare(s, set, mutators))).collect();
    let mut below_min_pl = Vec::new();
    // (seed, prepared, pl, oracle), in the sequential order.
    let mut units = Vec::new();
    for &(pl, oracle) in oracles {
        for (seed, (_, prep)) in seeds.iter().zip(&prepared) {
            if seed.min_pl > pl {
                below_min_pl.push((seed.id.clone(), pl));
            } else {
                units.push((*seed, prep, pl, oracle));
            }
        }
    }

    let unit_result = |i: usize| {
        let (seed, prep, pl, oracle) = units[i];
        catch_unwind(AssertUnwindSafe(|| run_unit(seed, prep, pl, oracle, mutators, cfg, master_seed))).map_err(
            |payload| UnitPanic { seed_id: seed.id.clone(), pl, message: panic_message(payload.as_ref()) },
        )
    };
    let threads = threads.clamp(1, units.len().max(1));
    let mut results: Vec<(usize, Result<SeedRun<L>, UnitPanic>)> = if threads == 1 {
        (0..units.len()).map(|i| (i, unit_result(i))).collect()
    } else {
        let next = AtomicUsize::new(0);
        let done = Mutex::new(Vec::with_capacity(units.len()));
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                    if i >= units.len() {
                        break;
                    }
                    let r = unit_result(i);
                    done.lock().unwrap_or_else(|e| e.into_inner()).push((i, r));
                });
            }
        });
        done.into_inner().unwrap_or_else(|e| e.into_inner())
    };
    results.sort_by_key(|(i, _)| *i);

    let mut runs = Vec::with_capacity(results.len());
    let mut panics = Vec::new();
    for (_, r) in results {
        match r {
            Ok(r) => runs.push(r),
            Err(p) => panics.push(p),
        }
    }
    let run = Run {
        module: cfg.module.clone(),
        master_seed,
        config: cfg.clone(),
        mutators: mutators.iter().map(|m| m.id()).collect(),
        pls: oracles.iter().map(|(pl, _)| *pl).collect(),
        prepared,
        below_min_pl,
        not_imported: set.skipped.iter().map(|(id, why)| (id.clone(), why.to_string())).collect(),
        runs,
    };
    (run, panics)
}
