// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The oracle interface (plan §2.2) and the real-pipeline oracle.
//!
//! Everything is evaluated at the production scoring config C2: `RECOMMENDED_SEVERITY`
//! weights, block threshold `T = RECOMMENDED_THRESHOLD`. The harness itself runs with
//! `block_threshold = u32::MAX` (full, uncut score), so the decision at `T` is derived
//! OFFLINE from the score, exactly like the fast≡full oracle in
//! `crates/waf-corpus/tests/validation.rs` (`decide`).

use regex::{RegexSet, RegexSetBuilder};
use waf_core::{ScoreContribution, SeverityScores};
use waf_corpus::{
    CaseOutcome, FieldRef, Harness, Prepared, Verdict, RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD,
};
use waf_detection::sqli::SQLI_RULES;

use crate::ablated;
use crate::probe::Probe;

/// Severity weights every oracle scores with (C2).
pub const SEVERITY: SeverityScores = RECOMMENDED_SEVERITY;
/// Block threshold `T` the decision is derived at (C2).
pub const THRESHOLD: u32 = RECOMMENDED_THRESHOLD;

/// Lazy-DFA cache budget of every `RegexSet` the fuzzer's oracles compile: the
/// `PipelineOracle`'s SQLi diagnostic set and the `AblatedOracle`'s rule tables. The same
/// budget as the datapath sets ([`waf_detection::LAZY_DFA_CACHE_BYTES`], M2 famiglia 6):
/// the `regex` default (2 MiB) falls back silently to the PikeVM once a set's minimum
/// cache exceeds it, and the SQLi table needs ~1.4 MiB since famiglia 6. Offline tooling,
/// but a search runs millions of evaluations on these sets. `tests/dfa_cache_budget.rs`
/// pins every such set at ≤ 50% of it (M2 famiglia 7, FIX-6 D-7).
pub const ORACLE_DFA_CACHE_BYTES: usize = waf_detection::LAZY_DFA_CACHE_BYTES;

/// Compile `patterns` into a `RegexSet` with [`ORACLE_DFA_CACHE_BYTES`]: the one builder
/// of the oracles' sets.
pub fn oracle_regex_set<I, S>(patterns: I) -> Result<RegexSet, regex::Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    RegexSetBuilder::new(patterns).dfa_size_limit(ORACLE_DFA_CACHE_BYTES).build()
}

/// Enforced decision at a threshold (Allow / Block / Reject), DEC 1 of `ARCHITECTURE.md`
/// §7 ("the decision coincides").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
    Reject,
}

/// The decision a `threshold = MAX` outcome would get at `threshold`. Same mapping as
/// `decide` in `crates/waf-corpus/tests/validation.rs`: a pipeline Reject (smuggling)
/// stays Reject, a pipeline Block (normalization limit ≈ 400) stays Block, otherwise the
/// full score is compared with the threshold.
pub fn decide(o: &CaseOutcome, threshold: u32) -> Decision {
    match o.verdict {
        Verdict::Reject => Decision::Reject,
        Verdict::Block => Decision::Block,
        Verdict::Allow if o.score >= threshold => Decision::Block,
        Verdict::Allow => Decision::Allow,
    }
}

/// Outcome class of an evaluation (plan §2.4, as in the PR-0 spike).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeClass {
    /// Not blocked and no rule fired at all.
    B0,
    /// Not blocked, but some rule fired (score below `T`).
    B1,
    /// Blocked or rejected at `T`.
    Blocked,
}

/// One way the fast path disagrees with the full path. The set mirrors the fast≡full
/// oracle of `crates/waf-corpus/tests/validation.rs` (`fastpath_equivalence_on_corpus`)
/// and `ARCHITECTURE.md` §7 DEC 1 / DEC 3; any of them is a `PREFILTER_UNSOUND` finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrefilterViolation {
    /// (3) DEC 1: the enforced decision at `T` differs.
    DecisionMismatch { full: Decision, fast: Decision },
    /// (4) DEC 3, critical: the fast path skipped inspection although the full path
    /// blocks / rejects — a false negative introduced by the prefilter.
    SkipHidesBlock { full: Decision },
    /// Soundness (threshold-independent): the fast path skipped although rules fired
    /// in the full path ("prefilter miss ⟹ no rule matches" violated).
    SkipDespiteMatch { rules: Vec<String> },
    /// (7) Where inspection ran on both paths, the score differs.
    ScoreDrift { full: u32, fast: u32 },
    /// (7) Where inspection ran on both paths, the matched rules differ.
    RulesDrift { full: Vec<String>, fast: Vec<String> },
}

/// Compare a full-path and a fast-path outcome of the SAME request. Pure function, so it
/// is testable on hand-built outcomes (e.g. a fake fast path that skips everything).
/// Empty result = the prefilter behaved soundly on this request.
pub fn prefilter_violations(full: &CaseOutcome, fast: &CaseOutcome, threshold: u32) -> Vec<PrefilterViolation> {
    let mut out = Vec::new();
    let d_full = decide(full, threshold);
    let d_fast = decide(fast, threshold);
    if d_full != d_fast {
        out.push(PrefilterViolation::DecisionMismatch { full: d_full, fast: d_fast });
    }
    if fast.fastpath_skipped {
        if d_full != Decision::Allow {
            out.push(PrefilterViolation::SkipHidesBlock { full: d_full });
        }
        if !full.matched_rules.is_empty() {
            out.push(PrefilterViolation::SkipDespiteMatch { rules: full.matched_rules.clone() });
        }
    } else {
        if full.score != fast.score {
            out.push(PrefilterViolation::ScoreDrift { full: full.score, fast: fast.score });
        }
        if full.matched_rules != fast.matched_rules {
            out.push(PrefilterViolation::RulesDrift {
                full: full.matched_rules.clone(),
                fast: fast.matched_rules.clone(),
            });
        }
    }
    out
}

/// Result of evaluating one probe. Score, rules and contributions are the FULL path's
/// (threshold = MAX, so complete); `verdict` / `fast_verdict` are the decisions at `T`.
///
/// The plan's `reached_module` is deliberately omitted: its meaning (rule matched? value
/// reached the module's surfaces? the module ran?) is not defined, the pipeline does not
/// record which values a module scanned, and every defensible reading is derivable from
/// what is here — `rules` / `contributions` (filter by module, [`Eval::module_rules`]) for
/// "the module matched", [`Channel::is_in_scope`](crate::Channel::is_in_scope) for "the
/// channel reaches the content modules".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eval {
    /// Full cumulative score (C2 weights).
    pub score: u32,
    /// Rule ids that fired on the full path (includes a Reject's / normalization rule id).
    pub rules: Vec<String>,
    /// Per-rule score breakdown on the full path.
    pub contributions: Vec<ScoreContribution>,
    /// Full-path decision at `T`.
    pub verdict: Decision,
    /// Fast-path decision at `T`.
    pub fast_verdict: Decision,
    /// The fast path skipped content inspection (clean Allow by the prefilter).
    pub fastpath_skipped: bool,
    /// Normalization failed (defensive limit / parser rejection ≈ 400).
    pub normalization_failed: bool,
    /// `PREFILTER_UNSOUND` evidence; empty when fast ≡ full.
    pub prefilter: Vec<PrefilterViolation>,
}

impl Eval {
    /// Build from the full- and fast-path outcomes of the same request.
    pub fn from_outcomes(full: CaseOutcome, fast: &CaseOutcome, threshold: u32) -> Self {
        let prefilter = prefilter_violations(&full, fast, threshold);
        Eval {
            verdict: decide(&full, threshold),
            fast_verdict: decide(fast, threshold),
            fastpath_skipped: fast.fastpath_skipped,
            normalization_failed: full.normalization_failed,
            score: full.score,
            rules: full.matched_rules,
            contributions: full.contributions,
            prefilter,
        }
    }

    /// B0 / B1 / Blocked, from the full-path decision at `T`.
    pub fn class(&self) -> OutcomeClass {
        if self.verdict != Decision::Allow {
            OutcomeClass::Blocked
        } else if self.rules.is_empty() {
            OutcomeClass::B0
        } else {
            OutcomeClass::B1
        }
    }

    /// A `PREFILTER_UNSOUND` finding: the fast path disagreed with the full path.
    pub fn prefilter_unsound(&self) -> bool {
        !self.prefilter.is_empty()
    }

    /// Rule ids contributed by one module (`"sqli"`, `"xss"`, …), in firing order.
    pub fn module_rules(&self, module: &str) -> Vec<&str> {
        self.contributions
            .iter()
            .filter(|c| c.module == module)
            .map(|c| c.rule_id.as_str())
            .collect()
    }
}

/// Anything that scores a probe. `Sync`: one oracle per PL is shared by the worker
/// threads of [`crate::search::run_parallel`].
pub trait Oracle: Sync {
    fn eval(&self, p: &Probe) -> Eval;

    /// Diagnostic for the search fitness (plan §2.4, key 4): how many (inspected value,
    /// rule) pairs match for the rules that fired in `eval` (the evaluation of `p`). It
    /// never changes a verdict. Default: one pair per contribution (no per-value view).
    fn match_multiplicity(&self, p: &Probe, eval: &Eval) -> u32 {
        let _ = p;
        u32::try_from(eval.contributions.len()).unwrap_or(u32::MAX)
    }
}

/// The oracle label of [`PipelineOracle`] runs, recorded in every finding (`--replay`
/// accepts only findings with this label).
pub const PIPELINE_ORACLE: &str = "real pipeline (PipelineOracle, full + fast)";

/// The real corpus pipeline: ONE [`Harness`] (built once for its PL at C2 weights),
/// every probe evaluated on BOTH the full and the fast path, the two compared with
/// [`prefilter_violations`].
pub struct PipelineOracle {
    pl: u8,
    harness: Harness,
    /// `SQLI_RULES` active at `pl` (as `SqliModule::init`), for the match-multiplicity
    /// diagnostic only: the verdict always comes from the real pipeline.
    sqli_set: RegexSet,
}

// Seeds are evaluated in parallel with `std::thread::scope` (plan §2.6).
const _: () = {
    fn assert<T: Send + Sync>() {}
    let _ = assert::<PipelineOracle>;
};

impl PipelineOracle {
    /// # Panics
    /// When `pl` is not 1..=3 (callers validate user input first, see `cli`).
    pub fn new(pl: u8) -> Self {
        assert!((1..=3).contains(&pl), "paranoia level must be 1..=3, got {pl}");
        let sqli_set = oracle_regex_set(SQLI_RULES.iter().filter(|r| r.paranoia <= pl).map(|r| r.pattern))
            .expect("SQLI_RULES compile (the datapath compiles the same table)");
        Self { pl, harness: Harness::new(pl, SEVERITY), sqli_set }
    }

    pub fn pl(&self) -> u8 {
        self.pl
    }

    /// Evaluate a corpus-shaped field directly (full + fast).
    pub fn eval_field(&self, field: FieldRef<'_>) -> Eval {
        let full = self.harness.eval(field, false);
        let fast = self.harness.eval(field, true);
        Eval::from_outcomes(full, &fast, THRESHOLD)
    }
}

impl Oracle for PipelineOracle {
    fn eval(&self, p: &Probe) -> Eval {
        p.with_field(|field| self.eval_field(field))
    }

    /// `sqli` contributions: the (inspected value, `SQLI_RULES` rule) pairs over the
    /// module's surfaces and their comment-collapsed copies (block and line comments,
    /// [`ablated::collapse_sql_comments`]; the emulation of
    /// [`crate::ablated`], pinned to the real module by its fidelity test); every other
    /// module's contribution counts as one pair (their surfaces are not emulated).
    fn match_multiplicity(&self, p: &Probe, eval: &Eval) -> u32 {
        let others = eval.contributions.iter().filter(|c| c.module != ablated::MODULE).count();
        let sqli = if eval.contributions.iter().any(|c| c.module == ablated::MODULE) {
            p.with_field(|field| match self.harness.prepare(field) {
                Prepared::Ready(ctx) => {
                    ablated::match_pairs(&self.sqli_set, &ctx, Some(ablated::collapse_sql_comments))
                }
                Prepared::Rejected(_) | Prepared::NormalizationFailed(_) => 0,
            })
        } else {
            0
        };
        sqli.saturating_add(u32::try_from(others).unwrap_or(u32::MAX))
    }
}
