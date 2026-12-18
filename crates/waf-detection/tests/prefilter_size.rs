// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Compiled-size margin of the content prefilter (F1 M2 famiglia 3).
//!
//! `ContentPrefilter::new` and every module compile each group of their rules with the `regex`
//! crate's default `size_limit` and `expect` on failure, so a rule that grows a group past the
//! limit is a panic at startup, not a test failure. This test compiles the prefilter's groups
//! with HALF the default limit: it fails in CI while there is still a 50% margin in production.
//! A module's groups hold subsets of the same rules.

use std::time::Instant;

use regex::{RegexSet, RegexSetBuilder};
use waf_detection::{content_rules_split, scan_groups, sqli, xss};

/// `regex` 1.x default `RegexBuilder::size_limit` (10 MiB, see the crate docs).
const REGEX_DEFAULT_SIZE_LIMIT: usize = 10 * (1 << 20);

fn build(patterns: &[&str], size_limit: usize) -> Result<RegexSet, regex::Error> {
    RegexSetBuilder::new(patterns).size_limit(size_limit).build()
}

fn union_patterns(pl: u8) -> (Vec<&'static str>, Vec<&'static str>) {
    let (main, host) = content_rules_split(pl);
    (main.into_iter().map(|(_, p)| p).collect(), host.into_iter().map(|(_, p)| p).collect())
}

/// The patterns of every group of the prefilter's MAIN and HOST unions at `pl`.
fn prefilter_groups(pl: u8) -> Vec<(String, Vec<String>)> {
    let (main, host) = content_rules_split(pl);
    let mut out = Vec::new();
    for (bucket, rules) in [(scan_groups::PREFILTER_MAIN, main), ("prefilter HOST", host)] {
        let set = scan_groups::compile_patterns(bucket, &rules).expect("prefilter compiles");
        for (g, parts) in set.groups().enumerate() {
            out.push((format!("{bucket} PL{pl} group {g}"), parts.into_iter().map(|(_, p)| p).collect()));
        }
    }
    out
}

#[test]
fn prefilter_groups_keep_half_the_size_limit_free() {
    for pl in [1u8, 2, 3, 4] {
        for (name, patterns) in prefilter_groups(pl) {
            let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
            if let Err(e) = build(&patterns, REGEX_DEFAULT_SIZE_LIMIT / 2) {
                panic!(
                    "{name} no longer compiles within 50% of the regex default size_limit ({} bytes): {e}",
                    REGEX_DEFAULT_SIZE_LIMIT / 2
                );
            }
        }
    }
}

/// Smallest `size_limit` (bytes) under which `patterns` still compiles.
fn min_size_limit(patterns: &[&str]) -> usize {
    let (mut lo, mut hi) = (1usize, REGEX_DEFAULT_SIZE_LIMIT);
    assert!(build(patterns, hi).is_ok(), "does not compile at the default limit");
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if build(patterns, mid).is_ok() {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

fn best_compile_ms(patterns: &[&str]) -> f64 {
    (0..5)
        .map(|_| {
            let t = Instant::now();
            build(patterns, REGEX_DEFAULT_SIZE_LIMIT).unwrap();
            t.elapsed().as_secs_f64() * 1e3
        })
        .fold(f64::INFINITY, f64::min)
}

#[test]
#[ignore = "size report: run with --ignored --nocapture"]
fn size_report() {
    let handler: Vec<&str> =
        xss::XSS_RULES.iter().filter(|r| r.id == "xss-event-handler").map(|r| r.pattern).collect();
    let js_proto: Vec<&str> =
        xss::XSS_RULES.iter().filter(|r| r.id == "xss-javascript-proto").map(|r| r.pattern).collect();
    let xss_all: Vec<&str> = xss::XSS_RULES.iter().map(|r| r.pattern).collect();
    println!();
    println!("| automa | size_limit minimo (B) | margine vs 10 MiB | compilazione (ms, best of 5) |");
    println!("|---|---|---|---|");
    let row =|name: &str, p: &[&str]| {
        let min = min_size_limit(p);
        let margin = 100.0 * (1.0 - min as f64 / REGEX_DEFAULT_SIZE_LIMIT as f64);
        println!("| {name} | {min} | {margin:.2}% | {:.2} |", best_compile_ms(p));
    };
    row("xss-event-handler", &handler);
    row("xss-javascript-proto", &js_proto);
    row("XSS_RULES (PL3)", &xss_all);
    let taut_or: Vec<&str> =
        sqli::SQLI_RULES.iter().filter(|r| r.id == "sqli-tautology-or").map(|r| r.pattern).collect();
    let taut_and: Vec<&str> =
        sqli::SQLI_RULES.iter().filter(|r| r.id == "sqli-tautology-and").map(|r| r.pattern).collect();
    let sqli_all: Vec<&str> = sqli::SQLI_RULES.iter().map(|r| r.pattern).collect();
    row("sqli-tautology-or", &taut_or);
    row("sqli-tautology-and", &taut_and);
    for id in ["sqli-union-select", "sqli-set-operator"] {
        let p: Vec<&str> = sqli::SQLI_RULES.iter().filter(|r| r.id == id).map(|r| r.pattern).collect();
        if !p.is_empty() {
            row(id, &p);
        }
    }
    row("SQLI_RULES (PL3)", &sqli_all);
    for pl in [1u8, 3] {
        let (main, _) = union_patterns(pl);
        row(&format!("prefilter MAIN PL{pl}, all rules"), &main);
        for (name, patterns) in prefilter_groups(pl) {
            row(&name, &patterns.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }
}
