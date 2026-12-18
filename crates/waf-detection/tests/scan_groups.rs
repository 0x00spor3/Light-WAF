// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The group tables of `src/scan_groups.rs`: every part of every rule has a group, and the tool
//! that proposes one (FIX-DOS-PRODUCT). That the groups stay within their budget is checked in
//! `dfa_cache_budget.rs`, on the generated hostile inputs.

#[path = "support/hostile.rs"]
mod hostile;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use hostile::Size;
use regex_automata::hybrid::dfa::{Config, DFA};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::{Input, MatchKind};
use regex_syntax::hir::Hir;
use waf_detection::scan::{self, Table};
use waf_detection::{content_rules_split, rce, scan_groups, sqli, xss, Rule, LAZY_DFA_CACHE_BYTES};

/// `(rule id, pattern)` of every rule of a set.
type Rules = Vec<(&'static str, &'static str)>;

/// Every grouped set at the highest paranoia level, which holds the rules of the lower ones.
fn grouped_sets() -> Vec<(&'static str, Rules, Table)> {
    let rules = |table: &'static [Rule]| table.iter().map(|r| (r.id, r.pattern)).collect::<Rules>();
    scan_groups::TABLES
        .iter()
        .map(|(set, table)| {
            let rules = match *set {
                scan_groups::PREFILTER_MAIN => content_rules_split(u8::MAX).0,
                "sqli" => rules(sqli::SQLI_RULES),
                "xss" => rules(xss::XSS_RULES),
                "rce" => rules(rce::RCE_RULES),
                other => panic!("{other}: list the rules of this set here"),
            };
            (*set, rules, *table)
        })
        .collect()
}

const HOW_TO: &str = "Give the rule a row in src/scan_groups.rs: one group number per part, a part being a branch of \
    the pattern's top-level alternation. Put it in the smallest group, then run `cargo test -p waf-detection --test \
    dfa_cache_budget`: if that group goes over its budget, try another one or a new one, or run the tool \
    (`cargo test -p waf-detection --release --test scan_groups propose_groups -- --ignored --nocapture`). \
    See ARCHITECTURE.md, section 7.";

#[test]
fn every_part_of_every_rule_has_a_group() {
    let mut problems = Vec::new();
    for (set, rules, table) in grouped_sets() {
        let mut rows: BTreeMap<&str, usize> = BTreeMap::new();
        for (id, groups) in table {
            if rows.insert(id, groups.len()).is_some() {
                problems.push(format!("{set}: {id} has two rows"));
            }
        }
        for (id, pattern) in rules {
            let parts = scan::parts(pattern).expect("pattern parses").len();
            match rows.remove(id) {
                None => problems.push(format!("{set}: {id} ({parts} part(s)) has no row")),
                Some(n) if n != parts => problems.push(format!("{set}: {id} has {parts} part(s), its row lists {n}")),
                Some(_) => {}
            }
        }
        problems.extend(rows.keys().map(|id| format!("{set}: {id} has a row but the set has no such rule")));
    }
    assert!(problems.is_empty(), "group tables out of step with the rules:\n{}\n{HOW_TO}", problems.join("\n"));
}

// ── the tool ──────────────────────────────────────────────────────────────────

/// A group may fill at most this much of its 8 MiB cache on the tool's battery: half, so that an
/// input the battery does not hold still fits.
const TARGET_BYTES: usize = LAZY_DFA_CACHE_BYTES / 2;

/// The battery of the tool is larger than the one the guard scans in CI.
const TOOL: Size = Size { weightings: 3, subsets: 60, focus_subsets: 24, len: 1_000_000 };

/// `f` over `items` on every core, results in order.
fn parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let (next, out) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().saturating_sub(2).max(1));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(i) else { break };
                let r = f(item);
                out.lock().unwrap().push((i, r));
            });
        }
    });
    let mut out = out.into_inner().unwrap();
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

/// The cache (bytes) that one automaton over `parts` fills on its worst input; `usize::MAX` when
/// it is over `limit`.
fn worst_cache(parts: &[&Hir], inputs: &[&str], limit: usize) -> usize {
    let nfa = thompson::Compiler::new()
        .configure(thompson::Config::new().which_captures(WhichCaptures::None))
        .build_many_from_hir(parts)
        .expect("parts compile");
    let config = Config::new().match_kind(MatchKind::All).cache_capacity(limit).minimum_cache_clear_count(Some(0));
    let Ok(dfa) = DFA::builder().configure(config).build_from_nfa(nfa) else { return usize::MAX };
    let over = AtomicBool::new(false);
    let sizes = parallel(inputs, |hay| {
        if over.load(Ordering::Relaxed) {
            return usize::MAX;
        }
        let mut cache = dfa.create_cache();
        match dfa.try_search_fwd(&mut cache, &Input::new(*hay)) {
            Ok(_) => cache.memory_usage(),
            Err(_) => {
                over.store(true, Ordering::Relaxed);
                usize::MAX
            }
        }
    });
    sizes.into_iter().max().unwrap_or(0)
}

/// Proposes the rows of `src/scan_groups.rs` for every set (or the one named by `SCAN_SET`):
/// the parts from the most expensive to the cheapest, each in the first group that still fills at
/// most [`TARGET_BYTES`] on every generated input. Deterministic; minutes in a release build.
#[test]
#[ignore = "tool: run in release with --ignored --nocapture"]
fn propose_groups() {
    let only = std::env::var("SCAN_SET").ok();
    for (set, rules, _) in grouped_sets().into_iter().filter(|(s, _, _)| only.as_deref().is_none_or(|o| o == *s)) {
        let named: hostile::Rules = rules.iter().map(|(i, p)| (i.to_string(), p.to_string())).collect();
        let inputs = parallel(&hostile::battery(&named, TOOL), |i| i.hay());
        let mut hays: Vec<&str> = inputs.iter().map(String::as_str).collect();
        // Hardest first, so that a group over the limit is refused early.
        let all: Vec<Hir> = rules.iter().flat_map(|(_, p)| scan::parts(p).expect("pattern parses")).collect();
        let all: Vec<&Hir> = all.iter().collect();
        hays.sort_by_cached_key(|h| {
            let end = (0..=100_000.min(h.len())).rev().find(|i| h.is_char_boundary(*i)).unwrap_or(0);
            std::cmp::Reverse(worst_cache(&all, &[&h[..end]], 1 << 30))
        });

        let mut parts: Vec<(usize, usize, Hir, usize)> = Vec::new();
        for (rule, (_, pattern)) in rules.iter().enumerate() {
            for (k, hir) in scan::parts(pattern).expect("pattern parses").into_iter().enumerate() {
                let alone = worst_cache(&[&hir], &hays, 64 << 20);
                parts.push((rule, k, hir, alone));
            }
        }
        parts.sort_by_key(|(rule, k, _, alone)| (std::cmp::Reverse(*alone), *rule, *k));

        let mut groups: Vec<(Vec<&Hir>, usize)> = Vec::new();
        let mut rows: Vec<Vec<usize>> =
            rules.iter().map(|(_, p)| vec![0; scan::parts(p).expect("pattern parses").len()]).collect();
        for (rule, k, hir, alone) in &parts {
            let fits = groups.iter().position(|(members, first)| {
                // A part that fills a group by itself stays alone: little would fit beside it,
                // and alone it can jump between the literals its matches start with.
                if *first > TARGET_BYTES / 4 * 3 {
                    return false;
                }
                let mut with = members.clone();
                with.push(hir);
                worst_cache(&with, &hays, TARGET_BYTES) != usize::MAX
            });
            let g = fits.unwrap_or_else(|| {
                groups.push((Vec::new(), *alone));
                groups.len() - 1
            });
            groups[g].0.push(hir);
            rows[*rule][*k] = g;
        }
        println!("\n/// {} parts in {} groups.", parts.len(), groups.len());
        println!("pub const {}: Table = &[", set.rsplit(' ').next().unwrap_or(set).to_uppercase());
        for ((id, _), row) in rules.iter().zip(&rows) {
            println!("    (\"{id}\", &{row:?}),");
        }
        println!("];");
        for (g, (members, _)) in groups.iter().enumerate() {
            let used = worst_cache(members, &hays, 64 << 20);
            println!("// {set} group {g}: {} parts, at most {} KiB", members.len(), used >> 10);
        }
    }
}
