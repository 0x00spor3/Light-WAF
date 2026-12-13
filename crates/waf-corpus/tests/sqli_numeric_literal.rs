// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The SQL numeric literal of the SQLi rules' anchors (M2 famiglia 8): every documented form,
//! in every rule that anchors on a number, through the real normalizer + pipeline.
//!
//! `waf-detection/src/sqli.rs` has ONE definition of the literal (`sql_number!`), used by the
//! value-start anchors (families 6 and 7), by the anchor of a keyword glued to a number
//! (family 8), by family 6's constant-predicate operands, by the E-2 operands of the
//! tautologies and by the projection / VALUES literals of the set operators and UNION. Before
//! it, each place had its own number and missed `.5`, `1.` or a signed exponent (`1E+5 EXCEPT
//! SELECT 1,2`, `1 INTERSECT SELECT .5,2` were B0). Bite: removing a form from `sql_number!`
//! fails every template of the rules that use it for that form.

use waf_corpus::{run_case_fast, run_case_with, Case, Expect, Field, Module, RunResult, RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD};

/// The documented forms (FIX-8 §3): integer, decimal (`1.5`, `.5`, `1.`), scientific notation
/// with and without a sign, and hexadecimal (PostgreSQL >= 16, MySQL, SQL Server).
const FORMS: &[&str] = &["1", "1.5", ".5", "1.", "1e5", "1E+5", "1.5e-3", "0x1f"];

/// The glued form of family 8 is documented for PostgreSQL <= 14 only, which has no
/// hexadecimal literal; `1.` ends with `.`, so a word boundary is there anyway.
const GLUE_FORMS: &[&str] = &["1", "1.5", ".5", "1e5", "1E+5", "1.5e-3"];

/// (template with `{n}` for the number, rule that must fire, PL at which it is active).
const VALUE_START: &[(&str, &str, u8)] = &[
    ("{n} INTERSECT SELECT 1,2", "sqli-set-operator", 1),
    ("-{n} EXCEPT SELECT 1,2", "sqli-set-operator", 1),
    ("{n} UNION TABLE users", "sqli-union-select", 1),
    ("{n} OR NOT 0", "sqli-tautology-or", 1),
    ("+{n} OR true", "sqli-tautology-or", 1),
    ("{n}||true", "sqli-tautology-or", 1),
    ("{n} AND NOT 0", "sqli-tautology-and", 2),
];

/// Family 6's constant-predicate operands, after a quote breakout.
const OPERANDS: &[(&str, &str, u8)] = &[
    ("x' OR {n}={n}-- -", "sqli-tautology-or", 1),
    ("x' OR {n}<{n}-- -", "sqli-tautology-or", 1),
    ("x' OR NOT {n}-- -", "sqli-tautology-or", 1),
    ("x' OR {n} IS NOT NULL-- -", "sqli-tautology-or", 1),
    ("x' OR 1 IN ({n})-- -", "sqli-tautology-or", 1),
    ("x' OR {n} BETWEEN {n} AND {n}-- -", "sqli-tautology-or", 1),
    ("x' AND {n}={n}-- -", "sqli-tautology-and", 2),
];

/// The E-2 operands (`=`, comparison, LIKE), mid-value: no quote or value start before the
/// keyword, so neither family 6's anchor nor its operands apply. Since family 9 the `1=0` of
/// the first four rows is itself an anchor (the end of a constant predicate), so the rows
/// after an identifier (M2-P1) are the ones only the E-2 form takes; the number ends the
/// value, a comment or `)` (the E-2 right operand must end a token).
const E2_OPERANDS: &[(&str, &str, u8)] = &[
    ("1 and 1=0 or {n}={n}", "sqli-tautology-or", 1),
    ("1 and 1=0 or {n}<{n}", "sqli-tautology-or", 1),
    ("1 and 1=0 or {n} like {n}", "sqli-tautology-or", 1),
    ("x' or 1=0 and {n}>{n}-- -", "sqli-tautology-and", 2),
    ("abc or {n}={n}", "sqli-tautology-or", 1),
    ("abc or {n}<{n}-- -", "sqli-tautology-or", 1),
    ("(abc or {n} like {n})", "sqli-tautology-or", 1),
    ("abc and {n}>={n}#", "sqli-tautology-and", 2),
];

/// A literal in the projection of a set operator, in UNION VALUES, and in the parenthesised
/// UNION SELECT, signed or not.
const PROJECTIONS: &[(&str, &str, u8)] = &[
    ("1 INTERSECT SELECT {n},2", "sqli-set-operator", 1),
    ("x' EXCEPT SELECT -{n}-- -", "sqli-set-operator", 1),
    ("1 UNION VALUES ({n},2)", "sqli-union-select", 1),
    ("x' union values (-{n})-- -", "sqli-union-select", 1),
    ("1 UNION(SELECT {n})", "sqli-union-select", 1),
];

/// A keyword glued to the number (family 8).
const GLUED: &[(&str, &str, u8)] = &[
    ("{n}union select 1,2", "sqli-union-select", 1),
    ("x' and 1=0union(select {n},2)-- -", "sqli-union-select", 1),
    ("x' and 1={n}or 1=1-- -", "sqli-tautology-or", 1),
    ("1 or 1={n}and 1=1", "sqli-tautology-and", 2),
];

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// The rule fires on the full pipeline and on the fast path (the prefilter does not skip
/// it), and a Critical rule alone blocks.
fn check(template: &str, rule: &str, pl: u8, form: &str) -> Result<(), String> {
    let value = leak(template.replace("{n}", form));
    let case = Case {
        id: "numeric-literal",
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

fn run(table: &[(&str, &str, u8)], forms: &[&str]) {
    let mut failures = Vec::new();
    for &(template, rule, pl) in table {
        for form in forms {
            if let Err(e) = check(template, rule, pl, form) {
                failures.push(e);
            }
        }
    }
    assert!(failures.is_empty(), "{} form x rule row(s) open:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn every_value_start_anchor_takes_every_documented_number() {
    run(VALUE_START, FORMS);
}

#[test]
fn every_constant_predicate_operand_takes_every_documented_number() {
    run(OPERANDS, FORMS);
}

#[test]
fn every_e2_operand_takes_every_documented_number() {
    run(E2_OPERANDS, FORMS);
}

#[test]
fn every_projection_and_values_literal_takes_every_documented_number() {
    run(PROJECTIONS, FORMS);
}

#[test]
fn a_keyword_glued_to_every_documented_number_is_seen() {
    run(GLUED, GLUE_FORMS);
}
