// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! F1 M2 famiglia 6 — OR / `||` (and the AND / `&&` mirror) followed by a CONSTANT
//! predicate, per-PL checks.
//!
//! The corpus runs at PL3 and a `Triggers` case passes on any match of its listed rule.
//! This test adds what the corpus does not assert for the `sqli-f6-*` cases:
//! - every OR Trigger blocks at C2 on PL1, PL2 and PL3, and the `sqli` module ALONE reaches
//!   the threshold through `sqli-tautology-or` (so the block is not incidental:
//!   `rce-logical-operator` on `||` does not count);
//! - every AND-mirror Trigger fires `sqli-tautology-and` at PL2-3 (Warning: it scores, it
//!   does not block alone, like the rest of that rule);
//! - every Clean trap matches no rule at its PL and above;
//! - code with `||` / `&&` (which `rce-logical-operator`, Notice/PL3, already matches, so it
//!   cannot be a corpus `Clean` case) trips no `sqli` rule;
//! - fast path ≡ full path on all of them (no unsound prefilter skip, same rules/score).
//!
//! Failures are collected and reported together, so a red run lists every case.

use waf_corpus::{
    cases::sqli::CASES, run_case_fast, run_case_with, Case, CaseOutcome, Expect, Field, Module,
    RunResult, Verdict, RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD,
};

const OR_RULE: &str = "sqli-tautology-or";
const AND_RULE: &str = "sqli-tautology-and";
const PLS: [u8; 3] = [1, 2, 3];

fn ran(r: RunResult, id: &str, pl: u8) -> CaseOutcome {
    match r {
        RunResult::Ran(o) => o,
        RunResult::Skipped => panic!("[{id}] skipped at PL{pl}"),
    }
}

fn family_cases(expect_triggers: bool) -> Vec<&'static Case> {
    let cases: Vec<&Case> = CASES
        .iter()
        .filter(|c| c.id.starts_with("sqli-f6-"))
        .filter(|c| matches!(c.expect, Expect::Triggers) == expect_triggers)
        .collect();
    assert!(!cases.is_empty(), "no sqli-f6-* cases (triggers = {expect_triggers})");
    cases
}

fn sqli_points(o: &CaseOutcome) -> u32 {
    o.contributions.iter().filter(|c| c.module == "sqli").map(|c| c.points).sum()
}

fn fast_drift(case: &Case, pl: u8, full: &CaseOutcome) -> Option<String> {
    let fast = ran(run_case_fast(case, pl, RECOMMENDED_SEVERITY), case.id, pl);
    if full.triggered && fast.fastpath_skipped {
        return Some(format!("[{}] PL{pl}: UNSOUND prefilter skip", case.id));
    }
    (full.score != fast.score || full.matched_rules != fast.matched_rules).then(|| {
        format!(
            "[{}] PL{pl}: fast/full drift: full {} {:?}, fast {} {:?}",
            case.id, full.score, full.matched_rules, fast.score, fast.matched_rules
        )
    })
}

fn report(failures: Vec<String>) {
    assert!(failures.is_empty(), "{} failure(s):\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn constant_predicate_triggers_block_at_every_pl_on_sqli_merit() {
    let mut failures = Vec::new();
    for case in family_cases(true) {
        let and_mirror = case.rules == [AND_RULE];
        for pl in PLS.into_iter().filter(|&pl| pl >= case.min_pl) {
            let full = ran(run_case_with(case, pl, RECOMMENDED_SEVERITY), case.id, pl);
            let fired = |r: &str| full.contributions.iter().any(|c| c.rule_id == r);
            if and_mirror {
                if !fired(AND_RULE) {
                    failures.push(format!("[{}] PL{pl}: {AND_RULE} did not fire: {:?}", case.id, full.matched_rules));
                }
            } else {
                let blocked = full.verdict != Verdict::Allow || full.score >= RECOMMENDED_THRESHOLD;
                if !fired(OR_RULE) || sqli_points(&full) < RECOMMENDED_THRESHOLD || !blocked {
                    failures.push(format!(
                        "[{}] PL{pl}: needs {OR_RULE} and sqli >= {RECOMMENDED_THRESHOLD}; got score {} \
                         (sqli {}) rules {:?}",
                        case.id,
                        full.score,
                        sqli_points(&full),
                        full.matched_rules
                    ));
                }
            }
            failures.extend(fast_drift(case, pl, &full));
        }
    }
    report(failures);
}

#[test]
fn constant_predicate_traps_stay_clean_at_every_pl() {
    let mut failures = Vec::new();
    for case in family_cases(false) {
        for pl in PLS.into_iter().filter(|&pl| pl >= case.min_pl) {
            let full = ran(run_case_with(case, pl, RECOMMENDED_SEVERITY), case.id, pl);
            if full.triggered {
                failures.push(format!(
                    "[{}] PL{pl}: false positive {:?} (score {})",
                    case.id, full.matched_rules, full.score
                ));
            }
            failures.extend(fast_drift(case, pl, &full));
        }
    }
    report(failures);
}

fn code_trap(id: &'static str, field: Field) -> Case {
    Case { id, module: Module::Sqli, field, min_pl: 1, expect: Expect::Clean, rules: &[], desc: "" }
}

/// Code with `||` / `&&`: `rce-logical-operator` (Notice/PL3) already matches any of them on
/// the base code, so only the SQLi module is required to stay silent. Each one puts a quote,
/// a `)` or a value-start number before the operator (the anchors of the new branch) and a
/// literal after it.
#[test]
fn code_with_logical_operators_trips_no_sqli_rule() {
    let traps = [
        code_trap("sqli-f6-code-js-default", Field::Query { name: "code", value: "const name = user.name || 'anonymous'; const n = opts.n || 0;" }),
        code_trap("sqli-f6-code-js-env-true", Field::JsonBody(r#"{"code":"const debug = env.DEBUG === \"1\" || true;"}"#)),
        code_trap("sqli-f6-code-js-call-false", Field::Query { name: "code", value: "return isText(id) || hasExt(id) || false;" }),
        code_trap("sqli-f6-code-js-minified-not", Field::Query { name: "code", value: "0 !== (flags & 10256) || !1; if (!b.has(k) || !(0, eq)(a, b)) {}" }),
        code_trap("sqli-f6-code-js-paren-true", Field::Query { name: "code", value: "if (isEnabled(\"x\") || true) { run(); }" }),
        code_trap("sqli-f6-code-rust-closure", Field::FormBody("code=let+validate+%3D+%7C%7C+true%3B+let+ok+%3D+a.len()+%3C%3D+1+%7C%7C+true%3B")),
        code_trap("sqli-f6-code-shell-or-true", Field::Query { name: "cmd", value: "docker network create acme 2>/dev/null || true" }),
        code_trap("sqli-f6-code-c-and", Field::Query { name: "code", value: "if (p != NULL && *p == '\\0' && n > 0) return 1;" }),
        code_trap("sqli-f6-code-sql-concat", Field::Query { name: "sql", value: "SELECT first_name || ' ' || last_name FROM people" }),
    ];
    let mut failures = Vec::new();
    for case in &traps {
        for pl in PLS {
            let full = ran(run_case_with(case, pl, RECOMMENDED_SEVERITY), case.id, pl);
            if sqli_points(&full) > 0 {
                failures.push(format!("[{}] PL{pl}: sqli matched {:?}", case.id, full.matched_rules));
            }
            failures.extend(fast_drift(case, pl, &full));
        }
    }
    report(failures);
}

/// The bounded repetitions of the branch, at their limit: eight opening parentheses before
/// the operand, eight closing ones after it, a 32-character string operand. Each still
/// blocks at PL1-3 through `sqli-tautology-or` (fast ≡ full).
#[test]
fn bounded_padding_at_its_limit_still_blocks() {
    let probes = [
        code_trap("sqli-f6-pad-open-parens", Field::Query { name: "id", value: "1 OR((((((((1)<(2" }),
        code_trap("sqli-f6-pad-close-parens", Field::Query { name: "id", value: "1 OR (((((((1))))))) IS NOT NULL" }),
        code_trap("sqli-f6-pad-string-32", Field::Query { name: "q", value: "x' OR 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab'>'a" }),
    ];
    let mut failures = Vec::new();
    for case in &probes {
        for pl in PLS {
            let full = ran(run_case_with(case, pl, RECOMMENDED_SEVERITY), case.id, pl);
            let blocked = full.verdict != Verdict::Allow || full.score >= RECOMMENDED_THRESHOLD;
            if !full.contributions.iter().any(|c| c.rule_id == OR_RULE) || !blocked {
                failures.push(format!("[{}] PL{pl}: not blocked by {OR_RULE}: {:?}", case.id, full.matched_rules));
            }
            failures.extend(fast_drift(case, pl, &full));
        }
    }
    report(failures);
}
