// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `ScanSet` finds exactly what one `RegexSet` over the same rules finds (FIX-DOS-PRODUCT):
//! split into parts and groups, when a group gives up and its parts are scanned one at a time,
//! when a group has no lazy DFA at all, and whatever values came before.

#[path = "support/hostile.rs"]
mod hostile;

use hostile::Size;
use regex::RegexSet;
use waf_detection::scan::{ScanSet, RETAIN_BYTES};
use waf_detection::{content_rules_split, nosql, rce, scan_groups, sqli, xss, Rule, LAZY_DFA_CACHE_BYTES};

type Rules = Vec<(&'static str, &'static str)>;

/// The grouped sets, and one ungrouped module.
fn sets() -> Vec<(&'static str, Rules)> {
    let rules = |table: &'static [Rule]| table.iter().map(|r| (r.id, r.pattern)).collect::<Rules>();
    vec![
        (scan_groups::PREFILTER_MAIN, content_rules_split(3).0),
        ("sqli", rules(sqli::SQLI_RULES)),
        ("xss", rules(xss::XSS_RULES)),
        ("rce", rules(rce::RCE_RULES)),
        ("nosql", rules(nosql::NOSQL_RULES)),
    ]
}

fn compile(set: &str, rules: &Rules, budget: usize) -> ScanSet {
    let table = scan_groups::TABLES.iter().find(|(name, _)| *name == set);
    match table {
        Some((_, table)) => ScanSet::grouped(rules, table, budget),
        None => ScanSet::single(rules.iter().map(|(_, p)| *p), budget),
    }
    .expect("set compiles")
}

/// Generated values of many lengths, cut from the hostile battery: short ones match one or two
/// rules, long ones most of the table. Some hold non-ASCII text.
fn values(rules: &Rules) -> Vec<String> {
    let named: hostile::Rules = rules.iter().map(|(i, p)| (i.to_string(), p.to_string())).collect();
    let size = Size { weightings: 3, subsets: 20, focus_subsets: 4, len: 12_000 };
    let mut out = vec![String::new()];
    for input in hostile::battery(&named, size) {
        let chars: Vec<char> = input.hay().chars().collect();
        let mut at = 0;
        for len in [1, 5, 17, 40, 40, 90, 90, 200, 500, 2000, 8000] {
            out.push(chars.iter().skip(at).take(len).collect());
            at += len;
        }
    }
    let accented: Vec<String> = out.iter().step_by(7).map(|v| v.replace(' ', " \u{e8}\u{4e2d}\u{FFFD}")).collect();
    out.extend(accented);
    out
}

/// Every value of `values`, scanned one after the other by one scanner, against the oracle.
fn same_matches(name: &str, set: &ScanSet, oracle: &RegexSet, values: &[String]) {
    let mut scanner = set.scanner();
    for v in values {
        let expected: Vec<usize> = oracle.matches(v).into_iter().collect();
        let mut matched = vec![false; set.len()];
        scanner.matches(v, &mut matched);
        let found: Vec<usize> = (0..matched.len()).filter(|i| matched[*i]).collect();
        assert_eq!(found, expected, "{name}: different rules on {v:?}");
        assert_eq!(scanner.is_match(v), !expected.is_empty(), "{name}: is_match differs on {v:?}");
    }
}

/// The smallest budget, in steps, at which every group still has a lazy DFA: its cache then holds
/// little more than the minimum and is cleared all the time.
fn starved_budget(name: &str, rules: &Rules) -> usize {
    (1..)
        .map(|n| n * (64 << 10))
        .find(|b| compile(name, rules, *b).probe("").iter().all(|p| !p.gave_up))
        .expect("some budget fits")
}

#[test]
fn groups_and_fallback_find_what_one_regex_set_finds() {
    for (name, rules) in sets() {
        let oracle = RegexSet::new(rules.iter().map(|(_, p)| *p)).expect("set compiles");
        let values = values(&rules);
        assert!(values.iter().filter(|v| oracle.is_match(v)).count() > 100, "{name}: too few values match");

        same_matches(name, &compile(name, &rules, LAZY_DFA_CACHE_BYTES), &oracle, &values);

        // Every group scanned by parts: no lazy DFA fits one byte.
        let no_dfa = compile(name, &rules, 1);
        assert!(no_dfa.probe("x").iter().all(|p| p.gave_up));
        same_matches(&format!("{name}, no group DFA"), &no_dfa, &oracle, &values);
    }
}

/// A group forced to give up in the middle of a value, after it found some of the rules.
#[test]
fn a_group_that_gives_up_finds_what_one_regex_set_finds() {
    for (name, rules) in sets() {
        let oracle = RegexSet::new(rules.iter().map(|(_, p)| *p)).expect("set compiles");
        let values = values(&rules);
        let starved = compile(name, &rules, starved_budget(name, &rules));
        let gave_up = values.iter().flat_map(|v| starved.probe(v)).filter(|p| p.gave_up).count();
        assert!(gave_up > 0, "{name}: no group gave up, the test proves nothing");
        same_matches(&format!("{name}, starved"), &starved, &oracle, &values);
    }
}

/// The sizes an operator's rule file may have: halved into groups until each one fits.
#[test]
fn a_fitted_set_finds_what_one_regex_set_finds() {
    let (name, rules) = &sets()[0];
    let oracle = RegexSet::new(rules.iter().map(|(_, p)| *p)).expect("set compiles");
    let budget = starved_budget(name, rules) * 2;
    let set = ScanSet::fitted(rules.iter().map(|(_, p)| *p), budget).expect("set compiles");
    assert!(set.groups().count() > 1, "one group fits: the budget tests nothing");
    same_matches("fitted", &set, &oracle, &values(rules));
}

/// A rule without a row in the table is scanned all the same.
#[test]
fn a_rule_missing_from_the_table_is_still_scanned() {
    let rules = [("a-rule", "abc|xyz"), ("other-rule", "foo")];
    for table in [&[][..], &[("a-rule", &[0][..])][..], &[("a-rule", &[0, 1, 2][..]), ("other-rule", &[1][..])][..]] {
        let set = ScanSet::grouped(&rules, table, LAZY_DFA_CACHE_BYTES).expect("set compiles");
        assert_eq!(set.all_matches(["..xyz"].iter()), [0]);
        assert_eq!(set.all_matches(["..foo", "abc"].iter()), [0, 1]);
        assert!(set.all_matches(["ab"].iter()).is_empty());
    }
}

/// A cache that a request cleared or filled is not kept; the one of an ordinary request is.
#[test]
fn caches_of_hostile_requests_are_not_kept() {
    let (name, rules) = &sets()[0];
    let ordinary = ["hello world, this is plain prose"];
    let set = compile(name, rules, LAZY_DFA_CACHE_BYTES);
    set.all_matches(ordinary.iter());
    let kept = set.idle_cache_bytes();
    assert!(kept > 0, "an ordinary request keeps its caches");

    // One group starved of cache: the battery clears it.
    let named: hostile::Rules = rules.iter().map(|(i, p)| (i.to_string(), p.to_string())).collect();
    let size = Size { weightings: 1, subsets: 4, focus_subsets: 2, len: 200_000 };
    let battery = hostile::battery(&named, size);
    let patterns = || rules.iter().map(|(_, p)| *p);
    let budget = (1..)
        .map(|n| n * (64 << 10))
        .find(|b| !ScanSet::single(patterns(), *b).expect("set compiles").probe("")[0].gave_up)
        .expect("some budget fits");
    let starved = ScanSet::single(patterns(), budget).expect("set compiles");
    let mut cleared = 0;
    for input in &battery {
        let hay = input.hay();
        starved.all_matches(ordinary.iter());
        assert!(starved.idle_cache_bytes() > 0);
        let clears = starved.probe(&hay)[0].clears;
        starved.all_matches([&hay].iter());
        if clears > 0 {
            cleared += 1;
            assert_eq!(starved.idle_cache_bytes(), 0, "{}: a cleared cache was kept", input.mix);
        }
        // At the real budget nothing is cleared, but a cache may have grown past what is kept.
        set.all_matches([&hay].iter());
        assert!(set.idle_cache_bytes() <= RETAIN_BYTES * set.groups().count());
    }
    assert!(cleared > 0, "no input cleared the cache, the test proves nothing");
}
