// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `Harness` ≡ `run_case_with` / `run_case_fast` (F1 plan, PR-1).
//!
//! For every corpus case × PL1-3 × {full, fast}, ONE long-lived [`Harness`] per
//! `(pl, mode)` (one `#[test]` each) must produce the same [`CaseOutcome`] as the
//! per-case entry point (which builds a fresh pipeline every call). Reusing one harness
//! across the whole corpus also checks that nothing leaks from one evaluation into the
//! next: a harness that kept state between calls, or skipped/forced the prefilter gate,
//! diverges here.
//!
//! The harness evaluates EVERY case, including those `run_case*` skips because
//! `pl < min_pl`, so the reuse sequence is as long as possible; only the cases the
//! per-case entry point actually ran are compared.

use waf_core::SeverityScores;
use waf_corpus::{cases, run_case_fast, run_case_with, CaseOutcome, FieldRef, Harness, RunResult};

/// Deliberately NOT the default weights, so a harness that ignored its `severity`
/// argument would diverge on `score` / `contributions`.
const SEVERITY: SeverityScores = SeverityScores { critical: 7, error: 5, warning: 3, notice: 1 };

/// Every observable field of the outcome, compared as one tuple.
fn same(a: &CaseOutcome, b: &CaseOutcome) -> bool {
    a.triggered == b.triggered
        && a.score == b.score
        && a.matched_rules == b.matched_rules
        && a.contributions == b.contributions
        && a.verdict == b.verdict
        && a.normalization_failed == b.normalization_failed
        && a.fastpath_skipped == b.fastpath_skipped
}

/// One `(pl, mode)` slice: ONE harness reused across the whole corpus, compared case by
/// case against the per-case entry point. Split per slice so the test runner can run
/// the six slices in parallel.
fn check_equivalence(pl: u8, fast: bool) {
    let mode = if fast { "fast" } else { "full" };
    let all = cases::all();
    assert!(!all.is_empty(), "empty corpus: the equivalence check would be vacuous");

    let harness = Harness::new(pl, SEVERITY);
    let mut mismatches: Vec<String> = Vec::new();
    let mut compared = 0usize;
    for case in &all {
        let got = harness.eval(FieldRef::from(&case.field), fast);
        let want = if fast {
            run_case_fast(case, pl, SEVERITY)
        } else {
            run_case_with(case, pl, SEVERITY)
        };
        let want = match want {
            RunResult::Skipped => continue,
            RunResult::Ran(outcome) => outcome,
        };
        compared += 1;
        if !same(&got, &want) {
            mismatches.push(format!(
                "[{}] PL{pl} {mode}:\n  harness  = {got:?}\n  run_case = {want:?}",
                case.id
            ));
        }
    }

    assert!(compared > 0, "no case ran at PL{pl}: the equivalence check would be vacuous");
    assert!(
        mismatches.is_empty(),
        "PL{pl} {mode}: {} of {compared} evaluations diverged from the per-case runner:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn pl1_full() {
    check_equivalence(1, false);
}

#[test]
fn pl1_fast() {
    check_equivalence(1, true);
}

#[test]
fn pl2_full() {
    check_equivalence(2, false);
}

#[test]
fn pl2_fast() {
    check_equivalence(2, true);
}

#[test]
fn pl3_full() {
    check_equivalence(3, false);
}

#[test]
fn pl3_fast() {
    check_equivalence(3, true);
}
