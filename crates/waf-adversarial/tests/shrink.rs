// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Shrinking (F1 plan PR-5a acceptance), on the same ablated setups as the PR-4 engine
//! sanity tests:
//! - G-1 (no block-comment collapse): the minimized payload is at most 20 characters and
//!   still holds `union`, a comment separator and `select`;
//! - E-2 (pre-E-2 tautology table): the minimized payload still holds `OR` and a
//!   tautology;
//! - the anti-degeneration invariant BITES: without it the same shrinker reduces G-1 to a
//!   payload with no attack left;
//! - shrinking is deterministic, and `--replay` (`replay::replay`) reproduces every
//!   finding of these runs.

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use std::collections::BTreeMap;

use ablated_rules::{table_a10, table_pre_e2};
use waf_adversarial::ablated::{collapse_sql_comments as current_collapse, sqli_rules};
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::{sqli_mutators, Mutator};
use waf_adversarial::prepare::prepare;
use waf_adversarial::search::{self, search_seed, Cache, Mode, Run, SearchConfig, SeedRun};
use waf_adversarial::seeds::{self, SeedSet};
use waf_adversarial::shrink::{features, shrink, Feature, ShrinkConfig, Shrunk};
use waf_adversarial::{
    finding, replay, AblatedOracle, Channel, Class, Finding, Oracle, PipelineOracle, Probe, Seed,
};

const MASTER: u64 = 1;

fn shipped() -> SeedSet {
    seeds::load(&default_seeds_dir(), "sqli").expect("shipped seeds load")
}

fn only(ids: &[&str]) -> Vec<Box<dyn Mutator>> {
    sqli_mutators().into_iter().filter(|m| ids.contains(&m.id())).collect()
}

/// A set holding just `seed` (with the shipped reviewed contexts).
fn set_of(seed: &Seed) -> SeedSet {
    SeedSet { seeds: vec![seed.clone()], skipped: Vec::new(), contexts: shipped().contexts }
}

/// The G-1 run of PR-4 (`corpus:sqli-union-select-query`, {S6}, no collapse, PL1,
/// budget 2 000), shrunk with `shrink`.
fn g1_run(shrink: ShrinkConfig) -> (Run, SeedSet) {
    let set = shipped();
    let seed = set.seeds.iter().find(|s| s.id == "sqli-union-select-query").unwrap().clone();
    let one = set_of(&seed);
    let oracle = AblatedOracle::new(1, &sqli_rules(), None).unwrap();
    let cfg = SearchConfig { shrink, ..SearchConfig::new("sqli", 2_000) };
    let run = search::run(&one, &[(1, &oracle as &dyn Oracle)], &only(&["s6-block-comment"]), &cfg, MASTER);
    (run, one)
}

fn g1_shrunk(run: &Run) -> &Shrunk {
    let r = &run.runs[0];
    let hit = r.first_b0.as_ref().expect("G-1 rediscovered");
    r.shrunk_of(hit).expect("the hit was shrunk")
}

fn is_union_comment_select(p: &str) -> bool {
    regex::Regex::new(r"(?i)union(?:/\*.*?\*/|#[^\n]*\n|-- [^\n]*\n)+select").unwrap().is_match(p)
}

/// G-1 on the ablated oracle: the minimized payload is ≤ 24 characters and contains
/// `union`, a comment separator, `select` and a projection; it is still B0 there, and the
/// de-mutated witness was enforced. (It was `UNION/**/SELECT`, 15 characters, before the
/// semantic features: a SELECT with no projection, the artifact of FIX-9 D-5; it is now
/// `UNION/**/SELECT username`.)
#[test]
fn g1_minimized_payload_is_short_and_keeps_the_technique() {
    let (run, _) = g1_run(ShrinkConfig::default());
    let s = g1_shrunk(&run);
    let p = s.probe().payload;
    println!("G-1: {:?} → {:?} ({} evaluations, {} → {} mutation(s))", s.hit.probe.payload, p, s.evaluations, s.hit.chain.len(), s.chain.len());
    assert!(p.len() <= 24, "{p:?} is {} characters", p.len());
    assert!(is_union_comment_select(&p), "{p:?}");
    assert!(regex::Regex::new(r"(?i)select\s*\w").unwrap().is_match(&p), "no projection: {p:?}");
    assert_eq!(s.outcome.class, Class::B0);
    assert!(s.witness, "the hit's de-mutated form is blocked, so the witness applies");
    assert_eq!(s.features, [Feature::SetOperation]);
    assert!(s.evaluations <= ShrinkConfig::default().budget);
}

/// The anti-degeneration invariant bites: WITHOUT it, the same shrinker on the same hit
/// "minimizes" G-1 to a payload with no attack left (no `UNION … SELECT`), which is B0
/// only because there is nothing to detect. With it, the attack stays.
#[test]
fn without_the_invariant_g1_degenerates() {
    let (run, _) = g1_run(ShrinkConfig { anti_degeneration: false, ..ShrinkConfig::default() });
    let s = g1_shrunk(&run);
    let p = s.probe().payload;
    println!("G-1 without the invariant: {:?} → {p:?}", s.hit.probe.payload);
    assert_eq!(s.outcome.class, Class::B0);
    assert!(!features(&s.subject.tokens).contains(&Feature::SetOperation), "{p:?}");
    assert!(!is_union_comment_select(&p), "{p:?}");
    let code_tokens = s.subject.tokens.iter().filter(|t| !t.kind.is_separator()).count();
    assert!(code_tokens <= 1, "a trivial payload: {p:?}");

    let (run, _) = g1_run(ShrinkConfig::default());
    assert!(is_union_comment_select(&g1_shrunk(&run).probe().payload));
}

/// The WITNESS (check (b)) on its own: a one-rule table that needs a digit after
/// `UNION SELECT` (`union\s+select\s+\d`). S1 evades it with a line comment; the attack
/// feature alone would let the shrinker drop the projection (`UNION#\nSELECT` keeps
/// `UNION … SELECT`), but then the de-mutated `UNION SELECT` is no longer blocked: the
/// candidate is B0 because the attack is incomplete, not because of the evasion. The
/// witness keeps the digit.
#[test]
fn witness_keeps_what_the_rule_needs() {
    use waf_adversarial::AblatedRule;
    use waf_core::Severity;
    let table = [AblatedRule { id: "t-union", pattern: r"(?i)\bunion\s+select\s+\d", severity: Severity::Critical, paranoia: 1 }];
    let oracle = AblatedOracle::new(1, &table, None).unwrap();
    let seed = manual("sqli-witness", "1 UNION SELECT 1", "numeric");
    let set = set_of(&seed);
    let ms = only(&["s1-line-comment"]);
    let prepared = prepare(&seed, &set, &ms);
    let r = search_seed(&seed, &prepared, &oracle, 1, &ms, &SearchConfig::new("sqli", 200), MASTER);
    let hit = r.first_b0.clone().expect("S1 evades the one-rule table");
    let s = shrink(&prepared.subject, &hit, &oracle, &ms, "sqli", &ShrinkConfig::default(), &mut Cache::new());
    let p = s.probe().payload;
    println!("witness: {:?} → {p:?}", hit.probe.payload);
    assert!(s.witness);
    assert!(regex::Regex::new(r"\d$").unwrap().is_match(&p), "the projection digit was dropped: {p:?}");
    let witness = Probe::new(Channel::query("id"), waf_adversarial::shrink::demutate(&s.subject));
    assert_eq!(oracle.eval(&witness).verdict, waf_adversarial::Decision::Block, "{witness:?}");
}

/// Same hit, same oracle: same shrunk result (chain, deletions, payload, evaluations).
#[test]
fn shrinking_is_deterministic() {
    let (a, _) = g1_run(ShrinkConfig::default());
    let (b, _) = g1_run(ShrinkConfig::default());
    assert_eq!(g1_shrunk(&a), g1_shrunk(&b));
}

fn manual(id: &str, payload: &str, context: &str) -> Seed {
    Seed {
        id: id.to_string(),
        module: "sqli".to_string(),
        family: "test".to_string(),
        probe: Probe::new(Channel::query("id"), payload),
        context: context.to_string(),
        dialects: Vec::new(),
        min_pl: 1,
        source: "manual".to_string(),
    }
}

/// `OR 1<2`, `OR 1 LIKE 1`, `OR 0x1=0x1` (any case / spacing), as in `tests/search.rs`.
fn is_e2_form(payload: &str) -> bool {
    let re = regex::Regex::new(r"(?i)\bor\s+(?:1\s*<\s*2|1\s+like\s+1|0x1\s*=\s*0x1)\b").unwrap();
    re.is_match(payload)
}

/// A single-seed [`Run`] around `r` (for [`Finding::new`]).
fn wrap(r: SeedRun, seed: &Seed, set: &SeedSet, mutators: &[Box<dyn Mutator>]) -> Run {
    Run {
        module: "sqli".to_string(),
        master_seed: MASTER,
        config: SearchConfig::new("sqli", 0),
        mutators: mutators.iter().map(|m| m.id()).collect(),
        pls: vec![r.pl],
        prepared: vec![(seed.id.clone(), prepare(seed, set, mutators))],
        below_min_pl: Vec::new(),
        not_imported: Vec::new(),
        runs: vec![r],
    }
}

/// E-2 on the pre-E-2 table (`' OR 1=1`, string-single, every mutator, exhaustive, budget
/// 5 000): the first E-2 form found, shrunk, still holds `OR` and a tautology — and is
/// still a B0 there while the current WAF blocks it.
#[test]
fn e2_minimized_payload_keeps_or_and_the_tautology() {
    let seed = manual("sqli-e2-tautology", "' OR 1=1", "string-single");
    let set = set_of(&seed);
    let ms = sqli_mutators();
    let oracle = AblatedOracle::new(1, &table_pre_e2(), Some(current_collapse)).unwrap();
    let prepared = prepare(&seed, &set, &ms);
    let cfg = SearchConfig::new("sqli", 5_000).with_mode(Mode::Exhaustive { k: usize::MAX });
    let mut r = search_seed(&seed, &prepared, &oracle, 1, &ms, &cfg, MASTER);
    let hit = r
        .bypasses
        .iter()
        .find(|h| h.outcome.class == Class::B0 && is_e2_form(&h.probe.payload))
        .expect("an E-2 form")
        .clone();
    let s = shrink(&prepared.subject, &hit, &oracle, &ms, "sqli", &ShrinkConfig::default(), &mut Cache::new());
    let p = s.probe().payload;
    println!("E-2: {:?} → {:?} ({} evaluations)", hit.probe.payload, p, s.evaluations);
    assert_eq!(s.outcome.class, Class::B0);
    assert!(regex::Regex::new(r"(?i)\bor\b").unwrap().is_match(&p), "{p:?}");
    assert!(features(&s.subject.tokens).contains(&Feature::Tautology), "{p:?}");
    assert!(is_e2_form(&p) || p.len() <= hit.probe.payload.len(), "{p:?}");
    assert_eq!(PipelineOracle::new(1).eval(&s.probe()).verdict, waf_adversarial::Decision::Block, "{p:?}");

    // `--replay` reproduces it on the same oracle.
    r.shrunk = vec![s.clone()];
    let run = wrap(r, &seed, &set, &ms);
    let f = Finding::new(&run, &run.runs[0], &s, "pre-E-2 ablated");
    assert_eq!(replay::replay(&f, &set, &oracle, &ms), Vec::<String>::new());
}

/// Every finding of the G-1 run (any mutator, exhaustive) replays exactly on its oracle.
#[test]
fn every_finding_of_an_ablated_run_replays() {
    let set = shipped();
    let seed = set.seeds.iter().find(|s| s.id == "sqli-union-select-query").unwrap().clone();
    let one = set_of(&seed);
    let oracle = AblatedOracle::new(1, &sqli_rules(), None).unwrap();
    let cfg = SearchConfig::new("sqli", 400).with_mode(Mode::Exhaustive { k: 12 });
    let ms = sqli_mutators();
    let run = search::run(&one, &[(1, &oracle as &dyn Oracle)], &ms, &cfg, MASTER);
    let all = finding::collect(&run, "ablated");
    assert!(all.len() >= 8, "only {} findings: vacuous", all.len());
    let mut by_fp: BTreeMap<String, usize> = BTreeMap::new();
    for f in &all {
        assert_eq!(replay::replay(f, &one, &oracle, &ms), Vec::<String>::new(), "{f:#?}");
        *by_fp.entry(f.fingerprint.clone()).or_default() += 1;
    }
    println!("{} findings, {} distinct fingerprints", all.len(), by_fp.len());
}

// ── FIX-9 D-5: features by meaning ──────────────────────────────────────────────

/// A10 (the rules before M2 family 9) and the gate seeds of family 9, PL1: the three
/// baseline entries FIX-9 D-5 found to be artifacts of the shrinker. Each hit is a real
/// bypass on A10 (`… INTERSECT select null,version()`, `… or 1 IS NOT NULL`); shrinking it
/// with the shape-only features (the check before this change) gives the artifact,
/// with the semantic features it does not, and the result keeps the hit's meaning.
struct D5Case {
    seed: Seed,
    mutator: &'static str,
    /// The hit's payload (one of the search's bypasses).
    hit: &'static str,
    artifact: &'static str,
}

fn d5_cases() -> Vec<D5Case> {
    let union = manual("sqli-seed-predicate-union", "x' and 1=0 union select null,version()-- -", "string-single");
    let or = manual("sqli-seed-predicate-or", "x') and 1=2 or 1=1-- -", "string-single");
    vec![
        D5Case { seed: union.clone(), mutator: "s3-keyword", hit: "x' and 1=0 INTERSECT select null,version()-- -", artifact: "x'and 1=0 INTERSECT select()-- -" },
        D5Case { seed: union, mutator: "s3-keyword", hit: "x' and 1=0 EXCEPT select null,version()-- -", artifact: "x'and 1=0 EXCEPT select()-- -" },
        D5Case { seed: or, mutator: "s4-tautology", hit: "x') and 1=2 OR 1 IS NOT NULL-- -", artifact: "x')and 1=2 or NOT NULL-- -" },
    ]
}

#[test]
fn fix9_d5_artifacts_need_the_shape_only_features() {
    let oracle = AblatedOracle::new(1, &table_a10(), Some(current_collapse)).unwrap();
    let shape_only = ShrinkConfig { semantic_features: false, ..ShrinkConfig::default() };
    for case in d5_cases() {
        let set = set_of(&case.seed);
        let ms = only(&[case.mutator]);
        let prepared = prepare(&case.seed, &set, &ms);
        let cfg = SearchConfig::new("sqli", 2_000).with_mode(Mode::Exhaustive { k: usize::MAX });
        let r = search_seed(&case.seed, &prepared, &oracle, 1, &ms, &cfg, MASTER);
        let hit = r
            .bypasses
            .iter()
            .find(|h| h.probe.payload == case.hit)
            .unwrap_or_else(|| panic!("no hit {:?} in {:?}", case.hit, r.bypasses.iter().map(|h| &h.probe.payload).collect::<Vec<_>>()))
            .clone();
        let old = shrink(&prepared.subject, &hit, &oracle, &ms, "sqli", &shape_only, &mut Cache::new());
        let new = shrink(&prepared.subject, &hit, &oracle, &ms, "sqli", &ShrinkConfig::default(), &mut Cache::new());
        let (po, pn) = (old.probe().payload, new.probe().payload);
        println!("D-5: {:?} → shape-only {po:?} {:?}, semantic {pn:?} {:?}", hit.probe.payload, old.features, new.features);
        assert_eq!(po, case.artifact, "the shape-only check no longer reproduces the artifact");
        assert_ne!(pn, case.artifact);
        // The semantic result keeps every feature the hit has, by meaning, and is still a bypass.
        let have = features(&new.subject.tokens);
        assert!(new.features.iter().all(|f| have.contains(f)), "{pn:?}: {have:?} lacks {:?}", new.features);
        assert!(!old.features.iter().all(|f| features(&old.subject.tokens).contains(f)), "the artifact keeps its meaning: {po:?}");
        assert_eq!(new.outcome.class, hit.outcome.class, "{pn:?}");
    }
}

/// G-1 is the one existing case that moves: the shape-only features shrink it to
/// `UNION/**/SELECT` (no projection, an artifact of the FIX-9 D-5 kind), the semantic ones
/// keep one column. Same chain, same witness.
#[test]
fn semantic_features_keep_g1_projection() {
    let shape_only = ShrinkConfig { semantic_features: false, ..ShrinkConfig::default() };
    let (a, _) = g1_run(ShrinkConfig::default());
    let (b, _) = g1_run(shape_only);
    let (new, old) = (g1_shrunk(&a), g1_shrunk(&b));
    assert_eq!(old.probe().payload, "UNION/**/SELECT");
    assert_eq!(new.probe().payload, "UNION/**/SELECT username");
    assert_eq!((&new.chain, new.witness, &new.features), (&old.chain, old.witness, &old.features));
}

/// The good cases do not move: every B0 hit of the E-2 search (pre-E-2 table) shrinks to
/// exactly the shape-only result (chain, deletions, payload, evaluations, features), and the
/// witness case to the same result with fewer evaluations.
#[test]
fn semantic_features_leave_e2_and_the_witness_case_unchanged() {
    let shape_only = ShrinkConfig { semantic_features: false, ..ShrinkConfig::default() };

    let seed = manual("sqli-e2-tautology", "' OR 1=1", "string-single");
    let set = set_of(&seed);
    let ms = sqli_mutators();
    let oracle = AblatedOracle::new(1, &table_pre_e2(), Some(current_collapse)).unwrap();
    let prepared = prepare(&seed, &set, &ms);
    let cfg = SearchConfig::new("sqli", 5_000).with_mode(Mode::Exhaustive { k: usize::MAX });
    let r = search_seed(&seed, &prepared, &oracle, 1, &ms, &cfg, MASTER);
    let hits: Vec<_> = r.bypasses.iter().filter(|h| h.outcome.class == Class::B0).collect();
    assert!(hits.len() >= 5, "only {} B0 hits", hits.len());
    for hit in hits {
        let new = shrink(&prepared.subject, hit, &oracle, &ms, "sqli", &ShrinkConfig::default(), &mut Cache::new());
        let old = shrink(&prepared.subject, hit, &oracle, &ms, "sqli", &shape_only, &mut Cache::new());
        assert_eq!(new, old, "{:?}", hit.probe.payload);
    }

    use waf_adversarial::AblatedRule;
    use waf_core::Severity;
    let table = [AblatedRule { id: "t-union", pattern: r"(?i)\bunion\s+select\s+\d", severity: Severity::Critical, paranoia: 1 }];
    let oracle = AblatedOracle::new(1, &table, None).unwrap();
    let seed = manual("sqli-witness", "1 UNION SELECT 1", "numeric");
    let set = set_of(&seed);
    let ms = only(&["s1-line-comment"]);
    let prepared = prepare(&seed, &set, &ms);
    let r = search_seed(&seed, &prepared, &oracle, 1, &ms, &SearchConfig::new("sqli", 200), MASTER);
    let hit = r.first_b0.clone().expect("S1 evades the one-rule table");
    let new = shrink(&prepared.subject, &hit, &oracle, &ms, "sqli", &ShrinkConfig::default(), &mut Cache::new());
    let old = shrink(&prepared.subject, &hit, &oracle, &ms, "sqli", &shape_only, &mut Cache::new());
    // Same result; fewer evaluations (5, was 9): the candidates with no projection are now
    // refused before the oracle is asked.
    assert!(new.evaluations < old.evaluations, "{} vs {}", new.evaluations, old.evaluations);
    assert_eq!(Shrunk { evaluations: old.evaluations, ..new }, old);
}
