// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Lazy-DFA cache budget of the fuzzer oracles' `RegexSet`s (M2 famiglia 7, FIX-6 D-7).
//!
//! The twin of `waf-detection/tests/dfa_cache_budget.rs` for the offline sets: the
//! `PipelineOracle`'s SQLi diagnostic set and the `AblatedOracle`'s tables (the current
//! `SQLI_RULES` / `XSS_RULES` and every ablated fixture). Both oracles build them with
//! [`oracle_regex_set`], budget [`ORACLE_DFA_CACHE_BYTES`]. Below a set's minimum cache the
//! `regex` crate falls back silently to the PikeVM (~1000× slower): a search makes millions
//! of evaluations, so the margin is pinned here the same way, ≤ 50% of the budget, with the
//! minimum computed like the `regex` meta engine (forward and reverse Thompson NFA without
//! captures, lazy DFA with a start state per pattern and Unicode word boundaries).

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use regex_automata::hybrid;
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::syntax;
use waf_adversarial::ablated::{sqli_rules, xss_rules};
use waf_adversarial::oracle::{oracle_regex_set, ORACLE_DFA_CACHE_BYTES};
use waf_adversarial::AblatedRule;
use waf_detection::sqli::SQLI_RULES;

/// Minimum lazy-DFA cache capacity (bytes) of the `regex` meta engine for this set (the
/// computation of `waf-detection/tests/dfa_cache_budget.rs`, which checks it against the
/// real PikeVM threshold).
fn min_cache(patterns: &[&str]) -> usize {
    let hirs = syntax::parse_many_with(patterns, &syntax::Config::new()).expect("patterns parse");
    let nfa_cfg = thompson::Config::new()
        .utf8(true)
        .shrink(false)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(10 << 20));
    let fwd = thompson::Compiler::new().configure(nfa_cfg.clone()).build_many_from_hir(&hirs).expect("forward NFA");
    let rev = thompson::Compiler::new().configure(nfa_cfg.reverse(true)).build_many_from_hir(&hirs).expect("reverse NFA");
    let dfa = hybrid::dfa::Config::new().starts_for_each_pattern(true).unicode_word_boundary(true);
    dfa.get_minimum_cache_capacity(&fwd).unwrap().max(dfa.get_minimum_cache_capacity(&rev).unwrap())
}

/// Every set an oracle compiles: (name, patterns), at PL1-3 (`paranoia <= pl`, as the
/// oracles filter).
fn oracle_sets() -> Vec<(String, Vec<&'static str>)> {
    let tables: Vec<(&str, Vec<AblatedRule>)> = vec![
        ("ablated sqli (current)", sqli_rules()),
        ("ablated xss (current)", xss_rules()),
        ("ablated A1", ablated_rules::table_a1()),
        ("ablated A2", ablated_rules::table_a2()),
        ("ablated A3", ablated_rules::table_a3()),
        ("ablated A4", ablated_rules::table_a4()),
        ("ablated A6", ablated_rules::table_a6()),
        ("ablated A7", ablated_rules::table_a7()),
        ("ablated A8", ablated_rules::table_a8()),
        ("ablated A9", ablated_rules::table_a9()),
        ("ablated A10", ablated_rules::table_a10()),
        ("ablated A11", ablated_rules::table_a11()),
        ("ablated A12", ablated_rules::table_a12()),
        ("ablated A13", ablated_rules::table_a13()),
        ("ablated pre-E-2", ablated_rules::table_pre_e2()),
    ];
    let mut sets = Vec::new();
    for pl in 1..=3u8 {
        let pipeline: Vec<&str> = SQLI_RULES.iter().filter(|r| r.paranoia <= pl).map(|r| r.pattern).collect();
        sets.push((format!("PipelineOracle sqli PL{pl}"), pipeline));
        for (name, table) in &tables {
            sets.push((format!("{name} PL{pl}"), table.iter().filter(|r| r.paranoia <= pl).map(|r| r.pattern).collect()));
        }
    }
    sets
}

#[test]
fn every_oracle_set_needs_at_most_half_its_lazy_dfa_budget() {
    let mut over = Vec::new();
    for (name, patterns) in oracle_sets() {
        // The set compiles with the oracles' builder (and so with its budget).
        oracle_regex_set(&patterns).unwrap_or_else(|e| panic!("{name}: {e}"));
        let min = min_cache(&patterns);
        if min > ORACLE_DFA_CACHE_BYTES / 2 {
            over.push(format!(
                "{name}: needs {min} B of a {ORACLE_DFA_CACHE_BYTES} B budget ({:.0}%)",
                100.0 * min as f64 / ORACLE_DFA_CACHE_BYTES as f64
            ));
        }
    }
    assert!(over.is_empty(), "lazy-DFA cache budget below 2× the minimum:\n{}", over.join("\n"));
}

/// The oracles' budget is the datapath's, not the `regex` default (2 MiB): the SQLi table
/// alone needs more than half of the default since M2 famiglia 6. Bite: back on the
/// default, the margin above fails for the SQLi sets.
#[test]
fn the_oracles_budget_is_the_datapath_budget() {
    assert_eq!(ORACLE_DFA_CACHE_BYTES, waf_detection::LAZY_DFA_CACHE_BYTES);
    let sqli_pl3: Vec<&str> = SQLI_RULES.iter().map(|r| r.pattern).collect();
    assert!(min_cache(&sqli_pl3) > (2 << 20) / 2, "the SQLi set fits half of the regex default: the bite is gone");
}

#[test]
#[ignore = "report: run with --ignored --nocapture"]
fn oracle_dfa_cache_report() {
    println!();
    println!("| set | rules | minimum cache (KiB) | budget (KiB) | share of budget |");
    println!("|---|---|---|---|---|");
    for (name, patterns) in oracle_sets() {
        let min = min_cache(&patterns);
        println!(
            "| {name} | {} | {} | {} | {:.1}% |",
            patterns.len(),
            min >> 10,
            ORACLE_DFA_CACHE_BYTES >> 10,
            100.0 * min as f64 / ORACLE_DFA_CACHE_BYTES as f64
        );
    }
}
