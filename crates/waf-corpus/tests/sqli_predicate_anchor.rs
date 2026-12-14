// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The constant predicate of the SQLi rules (M2 famiglia 9): every form, in every rule that
//! uses it, through the real normalizer + pipeline.
//!
//! `waf-detection/src/sqli.rs` defines the literal (`const_literal!`) and the comparison
//! (`const_comparison!`) of a constant predicate ONCE. Family 6 uses them for what may follow
//! OR / AND (`x' OR 1<>1`); family 9 builds from them the END of a constant predicate
//! (`const_predicate_end!`), the anchor of an operator placed after the predicate in the
//! middle of the value: a set operator (`x' and 1=0 INTERSECT select …`), UNION TABLE, and the
//! constant-predicate form of the tautologies (`x' and 1=2 or 'b'>'a'`, `… or(1)=(1)`,
//! `… ||true`). Before family 9 the anchors took a number only at the start of the value, so
//! each of these was B0 at PL1. Bite: removing a literal or a comparison from the macros fails
//! that form in every template below, the family-6 side included.

use waf_corpus::{run_case_fast, run_case_with, Case, Expect, Field, Module, RunResult, RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD};

/// Constant predicates: every comparison, every kind of literal on each side (number in
/// every form, string, NULL, TRUE, FALSE), with and without parentheses around the left
/// operand. The right operand is never a quoted string or `)`: those end with a quote or a
/// parenthesis, which the older breakout anchor already takes, so they would not bite.
const PREDICATES: &[&str] = &[
    "1=0",
    "1=1",
    "1<>1",
    "1!=1",
    "2<1",
    "1>2",
    "1 <= 0",
    "1>=2",
    "1<=>2",
    "1 like 2",
    "1 not like 1",
    ".5=1E+5",
    "1.5e-3>0x1f",
    "'1'=0",
    "'a'<>null",
    "\"b\"=true",
    "null=1",
    "true<>0",
    "false = true",
    "(1)=0",
    "((1)) = 1",
    "( 'a' )<>1",
];

/// (template with `{p}` for the predicate, rule that must fire, PL at which it is active):
/// an operator after the predicate in the middle of the value (family 9).
const AFTER_PREDICATE: &[(&str, &str, u8)] = &[
    ("x' and {p} INTERSECT select 1,2-- -", "sqli-set-operator", 1),
    ("1 and {p} EXCEPT select null,version()", "sqli-set-operator", 1),
    ("x') and {p} UNION TABLE users-- -", "sqli-union-select", 1),
    ("x' and {p} or NOT 0-- -", "sqli-tautology-or", 1),
    ("1 and {p} or 'b'>'a'", "sqli-tautology-or", 1),
    ("x' and {p} or(1)=(1)-- -", "sqli-tautology-or", 1),
    ("x' and {p}||true-- -", "sqli-tautology-or", 1),
    ("x' or {p} and NOT 0-- -", "sqli-tautology-and", 2),
    ("x' or {p}&&'b'>'a'-- -", "sqli-tautology-and", 2),
];

/// The same predicates AFTER the operator: family 6's constant-predicate form, after a quote
/// breakout and after a family-9 anchor, and after an identifier (M2 family 10: the same
/// predicate, `literal_predicate!` with strings of at most 4 characters).
const AS_OPERAND: &[(&str, &str, u8)] = &[
    ("x' OR {p}-- -", "sqli-tautology-or", 1),
    ("1 and 1=0 or {p}", "sqli-tautology-or", 1),
    ("x' AND {p}-- -", "sqli-tautology-and", 2),
    ("admin or {p}", "sqli-tautology-or", 1),
    ("t.col||{p}-- -", "sqli-tautology-or", 1),
    ("abc AND {p}", "sqli-tautology-and", 2),
];

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// The rule fires on the full pipeline and on the fast path (the prefilter does not skip
/// it), and at PL1 a Critical rule blocks.
fn check(template: &str, rule: &str, pl: u8, predicate: &str) -> Result<(), String> {
    let value = leak(template.replace("{p}", predicate));
    let case = Case {
        id: "predicate-anchor",
        module: Module::Sqli,
        field: Field::Query { name: "id", value },
        min_pl: pl,
        expect: Expect::Triggers,
        rules: &[],
        desc: "",
    };
    for (path, run) in [("full", run_case_with(&case, pl, RECOMMENDED_SEVERITY)), ("fast", run_case_fast(&case, pl, RECOMMENDED_SEVERITY))] {
        let RunResult::Ran(o) = run else { return Err(format!("{value:?} PL{pl} {path}: skipped")) };
        if !o.matched_rules.iter().any(|r| r == rule) {
            return Err(format!("{value:?} PL{pl} {path}: {rule} does not fire ({:?})", o.matched_rules));
        }
        if pl == 1 && o.score < RECOMMENDED_THRESHOLD {
            return Err(format!("{value:?} PL{pl} {path}: not blocked (score {})", o.score));
        }
    }
    Ok(())
}

fn run(table: &[(&str, &str, u8)]) {
    let mut failures = Vec::new();
    for &(template, rule, pl) in table {
        for predicate in PREDICATES {
            if let Err(e) = check(template, rule, pl, predicate) {
                failures.push(e);
            }
        }
    }
    assert!(failures.is_empty(), "{} predicate x template row(s) open:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn every_operator_after_every_constant_predicate_is_seen() {
    run(AFTER_PREDICATE);
}

#[test]
fn every_constant_predicate_is_an_operand_of_the_constant_predicate_form() {
    run(AS_OPERAND);
}
