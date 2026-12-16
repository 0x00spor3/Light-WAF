// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Lazy-DFA cache budget of every datapath `RegexSet` (the "cliff" test).
//!
//! The `regex` crate builds a set's lazy DFA only when its cache budget (`dfa_size_limit`,
//! default 2 MiB) can hold the automaton's MINIMUM set of states. Below that it falls back,
//! silently, to the PikeVM: same matches, ~1000× slower (a 1 MB value takes seconds). A
//! rule change that grows a set past its budget is therefore a latency / DoS regression
//! that no detection test sees, and the size test (`prefilter_size.rs`) checks the
//! compile-time `size_limit` only.
//!
//! This test computes the minimum cache each set needs, the way the `regex` crate's meta
//! engine computes it (forward and reverse Thompson NFA without captures, lazy DFA with a
//! start state per pattern and heuristic Unicode word boundaries), and requires it to be
//! at most HALF of the set's budget. A second test checks the computation against the real
//! `RegexSet`: just below the computed minimum it is on the PikeVM (slow), at the budget it
//! is on the lazy DFA (fast).
//!
//! Sets covered, at PL1-3: the content prefilter's MAIN and HOST unions (budget
//! [`LAZY_DFA_CACHE_BYTES`]) and every content module's own set (the full path: the
//! `regex` default budget, or [`LAZY_DFA_CACHE_BYTES`] where the module sets it). The
//! imported-CRS engine's buckets are sized by the operator's rule file, not by this tree,
//! and are out of scope here.
//!
//! The same lazy DFA gives up, whatever its budget, on the first byte >= 0x80 when the set
//! holds a Unicode word boundary, and the meta engine then rescans the input on the PikeVM
//! (FIX-NONASCII: 1 MB of Latin-1 text cost 3.5 s in the PL3 prefilter). The last three tests
//! pin that no datapath pattern has one, that the lazy DFA finishes Latin-1, CJK, U+FFFD and
//! mixed text, and what such a scan costs.

use std::time::{Duration, Instant};

use regex::RegexSetBuilder;
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::syntax;
use regex_automata::hybrid;
use waf_detection::{
    content_rules_split, header_injection, ldap, lfi_rfi, mail, nosql, path_traversal, rce, scanner, sqli, ssi, ssrf,
    ssti, xss, xxe, Rule, LAZY_DFA_CACHE_BYTES,
};

/// The `regex` crate's default lazy-DFA budget (`RegexSetBuilder::dfa_size_limit`).
const REGEX_DEFAULT_DFA_BYTES: usize = 2 << 20;

/// Minimum lazy-DFA cache capacity (bytes) the `regex` meta engine needs for this set:
/// the larger of the forward and reverse lazy DFAs' minimum.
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

/// A datapath automaton: its name, the `(rule id, pattern)` it compiles, its lazy-DFA budget.
type RuleSet = (String, Vec<(&'static str, &'static str)>, usize);

/// Every datapath set: (name, patterns, budget).
fn datapath_sets() -> Vec<(String, Vec<&'static str>, usize)> {
    datapath_rule_sets().into_iter().map(|(name, rules, budget)| (name, rules.iter().map(|(_, p)| *p).collect(), budget)).collect()
}

/// Every datapath automaton with the rule id of each pattern, PL1-3: the prefilter's unions,
/// every content module's set, and the stand-alone `Regex`es of the datapath (the prefilter's
/// and `nosql`'s key scans, `rce`'s User-Agent Shellshock scan, each `header_injection` rule),
/// each of those a set of one. All use the meta engine, so all can fall to the PikeVM.
fn datapath_rule_sets() -> Vec<RuleSet> {
    let mut sets = Vec::new();
    for pl in 1..=3u8 {
        let (main, host) = content_rules_split(pl);
        sets.push((format!("prefilter MAIN PL{pl}"), main, LAZY_DFA_CACHE_BYTES));
        sets.push((format!("prefilter HOST PL{pl}"), host, LAZY_DFA_CACHE_BYTES));
        let tables: [(&str, &[Rule]); 13] = [
            ("sqli", sqli::SQLI_RULES),
            ("xss", xss::XSS_RULES),
            ("path_traversal", path_traversal::PATH_TRAVERSAL_RULES),
            ("rce", rce::RCE_RULES),
            ("lfi_rfi", lfi_rfi::LFI_RFI_RULES),
            ("ssrf", ssrf::SSRF_RULES),
            ("ldap", ldap::LDAP_RULES),
            ("nosql", nosql::NOSQL_RULES),
            ("mail", mail::MAIL_RULES),
            ("scanner", scanner::SCANNER_RULES),
            ("ssi", ssi::SSI_RULES),
            ("ssti", ssti::SSTI_RULES),
            ("xxe", xxe::XXE_RULES),
        ];
        for (name, table) in tables {
            let p: Vec<(&str, &str)> = table.iter().filter(|r| r.paranoia <= pl).map(|r| (r.id, r.pattern)).collect();
            // `SqliModule::init` sets the explicit budget (M2-F6); the others keep the default.
            let budget = if name == "sqli" { LAZY_DFA_CACHE_BYTES } else { REGEX_DEFAULT_DFA_BYTES };
            if !p.is_empty() {
                sets.push((format!("module {name} PL{pl}"), p, budget));
            }
        }
        for (id, pattern, paranoia, _) in header_injection::rule_meta() {
            if paranoia <= pl {
                sets.push((format!("module header_injection PL{pl} {id}"), vec![(id, pattern)], REGEX_DEFAULT_DFA_BYTES));
            }
        }
    }
    // PL-independent stand-alone scans (`ContentPrefilter::new`, `NosqlModule::init`, `RceModule::init`).
    for (name, id, pattern) in [
        ("operator-key scan", "nosql-operator-key", nosql::NOSQL_OPERATOR_KEY_PATTERN),
        ("proto-pollution key scan", "proto-pollution-key", nosql::PROTO_POLLUTION_KEY_PATTERN),
        ("User-Agent Shellshock scan", "rce-shellshock-ua", rce::SHELLSHOCK_PATTERN),
    ] {
        sets.push((name.to_string(), vec![(id, pattern)], REGEX_DEFAULT_DFA_BYTES));
    }
    sets
}

#[test]
fn every_datapath_set_needs_at_most_half_its_lazy_dfa_budget() {
    let mut over = Vec::new();
    for (name, patterns, budget) in datapath_sets() {
        let min = min_cache(&patterns);
        if min > budget / 2 {
            over.push(format!("{name}: needs {min} B of a {budget} B budget ({:.0}%)", 100.0 * min as f64 / budget as f64));
        }
    }
    assert!(over.is_empty(), "lazy-DFA cache budget below 2× the minimum:\n{}", over.join("\n"));
}

fn scan_time(patterns: &[&str], dfa_size_limit: usize, hay: &str) -> Duration {
    let set = RegexSetBuilder::new(patterns).dfa_size_limit(dfa_size_limit).build().unwrap();
    let _ = set.is_match(hay);
    let t = Instant::now();
    std::hint::black_box(set.is_match(std::hint::black_box(hay)));
    t.elapsed()
}

/// The computed minimum is the real threshold of the `regex` crate: the MAIN PL3 union
/// with a budget 64 KiB below it scans a benign 100 kB value on the PikeVM, and with the
/// prefilter's budget on the lazy DFA, at least 20× faster (measured: ~1500×). Bite for the
/// computation above: if it drifted from the crate's, one side of this check fails.
#[test]
fn computed_minimum_is_the_real_pikevm_threshold() {
    let (main, _) = content_rules_split(3);
    let patterns: Vec<&str> = main.iter().map(|(_, p)| *p).collect();
    let min = min_cache(&patterns);
    let hay = "hello world ".repeat(100_000 / 12);
    let below = scan_time(&patterns, min - (64 << 10), &hay);
    let at_budget = scan_time(&patterns, LAZY_DFA_CACHE_BYTES, &hay);
    assert!(
        below > at_budget * 20,
        "below the minimum {below:?}, at the budget {at_budget:?}: the minimum ({min} B) is not the threshold"
    );
}

/// The cache-churning input of the `sqli_adversarial` bench (`dfa-cache-churn`): a
/// pseudo-random sequence of near misses of many rules, same generator and seed.
fn churn(len: usize) -> String {
    const V: &[&str] = &[
        "' or 1 is ", "' or not x ", "unio ", "selec ", "<sv ", "javascrip ", "../ ", "slee ", "$ ", "{ ",
        "' or 'b'>> ", "1 or 1 in ", "' or 2 between 1 an ", "' | ", "& ", "<scrip ", "onerro ", "etc/pas ",
        "/bin/ ", "file ", "*) ", "__prot ", "<!entit ", "<!-- ", "or ", "' or ((( ", "is not ", "like ",
        "' and not x ", "exe ", "waitfo ", "cas ", "x ", "q ", "z ", ") ",
    ];
    let mut s = String::with_capacity(len + 32);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    while s.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push_str(V[(x % V.len() as u64) as usize]);
    }
    s.truncate(len);
    s
}

/// The family-10 token run of the `sqli_adversarial` bench (`ident-random-tokens`): identifiers,
/// OR / AND / `||` / `&&`, the predicate keywords, numbers that do not end a token; same
/// generator and seed.
fn ident_tokens(len: usize) -> String {
    const V: &[&str] = &[
        " or ", " and ", "||", "&&", "abc", "x1", "_", "$", ".", " not ", "1x", "2kg", " is ", " nul", " in (", "(",
        " between ", " =", " <", " like ", " ", "true", "or", "and",
    ];
    let mut s = String::with_capacity(len + 32);
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    while s.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push_str(V[(x % V.len() as u64) as usize]);
    }
    s.truncate(len);
    s
}

/// How many times a forward scan of `hay` clears the set's lazy-DFA cache at `budget` (all
/// patterns, overlapping semantics, as the `regex` crate's set search). The meta engine gives
/// up on the lazy DFA after 3 clears with few bytes per state and finishes on the PikeVM.
fn cache_clears(patterns: &[&str], budget: usize, hay: &str) -> usize {
    let hirs = syntax::parse_many_with(patterns, &syntax::Config::new()).expect("patterns parse");
    let nfa_cfg = thompson::Config::new()
        .utf8(true)
        .shrink(false)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(10 << 20));
    let nfa = thompson::Compiler::new().configure(nfa_cfg).build_many_from_hir(&hirs).expect("forward NFA");
    let cfg = hybrid::dfa::Config::new()
        .match_kind(regex_automata::MatchKind::All)
        .starts_for_each_pattern(true)
        .unicode_word_boundary(true)
        .cache_capacity(budget);
    let dfa = hybrid::dfa::Builder::new().configure(cfg).build_from_nfa(nfa).expect("lazy DFA");
    let mut cache = dfa.create_cache();
    let _ = dfa.try_search_fwd(&mut cache, &regex_automata::Input::new(hay));
    cache.clear_count()
}

/// The minimum cache is not the whole story: a set can fit its budget and still meet so
/// many new states on a hostile value that the cache is cleared again and again, and the
/// `regex` crate then falls back to the PikeVM (M2 famiglia 9: an anchor with a 32-character
/// string operand that may start at every quote cleared the MAIN PL3 cache 22 times on the
/// churn input, 4.2 s per 1 MB scan instead of 43 ms, with the minimum at 35% of the budget).
/// Every set with the explicit budget scans the churn input, and 1 MB of family-9 near
/// misses, without one clear. Bite: the 32-character anchor fails it (FIX-9 §7).
#[test]
fn hostile_inputs_never_clear_the_lazy_dfa_cache() {
    let fill = |unit: &str| unit.repeat(1_000_000 / unit.len());
    let inputs = [
        ("dfa-cache-churn", churn(1_000_000)),
        ("pred-paren-padding", fill("((((((((1))))))))=((((((((0)))))))) or((((((((x ")),
        ("pred-string-operands", fill("'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'<>'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' or x ")),
        ("pred-short-strings", fill("'ab'<>'cd' or x 'e'=\"f\" and y ")),
        // M2 famiglia 10: an identifier anchor may start at every word.
        ("ident-paren-padding", fill("col or(((((((( 1 )))))))) is x ")),
        ("ident-random-tokens", ident_tokens(1_000_000)),
        // M2 XSS-APPTAG: the quote anchor of `xss-event-handler` may start at every quote, and
        // the start-of-value scheme anchor of `xss-javascript-proto` at every U+FFFD.
        ("apptag-quote-near-misses", fill("\"/ onabc == x' onfoo=\"bar\" '/onbegin=1 \" on = ' oncut ")),
        ("apptag-scheme-groups", fill("\u{FFFD}javascript: (a(b)c(d)e) (f)x \u{FFFD} javascript: ((g)(h) ")),
    ]
    .into_iter()
    .map(|(name, hay)| (name.to_string(), hay))
    // FIX-NONASCII: once the lazy DFA scans non-ASCII text instead of giving up, its
    // multi-byte characters must not churn the cache either.
    .chain(nonascii_inputs().into_iter().skip(1).map(|(name, hay)| (format!("nonascii-{name}"), hay)))
    .collect::<Vec<_>>();
    let mut cleared = Vec::new();
    for (name, patterns, budget) in datapath_sets().into_iter().filter(|(_, _, b)| *b == LAZY_DFA_CACHE_BYTES) {
        for (input, hay) in &inputs {
            let n = cache_clears(&patterns, budget, hay);
            if n > 0 {
                cleared.push(format!("{name} on {input}: {n} cache clear(s)"));
            }
        }
    }
    assert!(cleared.is_empty(), "lazy-DFA cache cleared on a hostile input:\n{}", cleared.join("\n"));
}

#[test]
#[ignore = "report: run with --ignored --nocapture"]
fn dfa_cache_report() {
    println!();
    println!("| set | rules | minimum cache (KiB) | budget (KiB) | share of budget |");
    println!("|---|---|---|---|---|");
    for (name, patterns, budget) in datapath_sets() {
        let min = min_cache(&patterns);
        println!("| {name} | {} | {} | {} | {:.1}% |", patterns.len(), min >> 10, budget >> 10, 100.0 * min as f64 / budget as f64);
    }
}

// ── non-ASCII text (FIX-NONASCII) ─────────────────────────────────────────────

/// 1 MB of benign text of each kind the lazy DFA used to give up on, plus ASCII prose as the
/// reference. None matches any rule, so every scan goes to the end of the input.
fn nonascii_inputs() -> [(&'static str, String); 5] {
    let fill = |unit: &str| unit.repeat(1_000_000 / unit.len());
    [
        ("ascii", fill("hello world this is plain prose with words ")),
        ("latin-1", fill("perché la città è più bella così und über größe naïve été à ")),
        ("cjk", fill("日本語のテキストです東京都中文字符我们")),
        ("u+fffd", fill("\u{FFFD}")),
        ("mixed", fill("hello città world 東京 data \u{FFFD} über value ")),
    ]
}

/// Does the forward lazy DFA of `patterns`, configured as the `regex` meta engine configures
/// it, finish a scan of `hay` (`Ok`) or give up (`Err(quit)`)? With a Unicode word boundary in
/// the NFA, every byte >= 0x80 is a quit byte, and the meta engine then rescans the whole input
/// on the PikeVM for every pattern of the set.
fn lazy_dfa_finishes(patterns: &[&str], budget: usize, hay: &str) -> Result<(), String> {
    let hirs = syntax::parse_many_with(patterns, &syntax::Config::new()).expect("patterns parse");
    let nfa_cfg = thompson::Config::new()
        .utf8(true)
        .shrink(false)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(10 << 20));
    let nfa = thompson::Compiler::new().configure(nfa_cfg).build_many_from_hir(&hirs).expect("forward NFA");
    let cfg = hybrid::dfa::Config::new()
        .match_kind(regex_automata::MatchKind::All)
        .starts_for_each_pattern(true)
        .unicode_word_boundary(true)
        .cache_capacity(budget);
    let dfa = hybrid::dfa::Builder::new().configure(cfg).build_from_nfa(nfa).expect("lazy DFA");
    let mut cache = dfa.create_cache();
    dfa.try_search_fwd(&mut cache, &regex_automata::Input::new(hay)).map(|_| ()).map_err(|e| e.to_string())
}

/// Rule-writing rule (ARCHITECTURE §7): no datapath pattern may contain a Unicode word boundary
/// (`\b`, `\B`, `\b{start}`, …). Write `(?-u:\b)`, or an explicit class where the ASCII form
/// would change a match (the rule's comment says why). Checked on the parsed pattern, so it
/// names the rule whatever the input. The next test checks the consequence on real text.
#[test]
fn no_datapath_pattern_has_a_unicode_word_boundary() {
    let mut found: std::collections::BTreeMap<&str, Vec<String>> = std::collections::BTreeMap::new();
    for (set, rules, _) in datapath_rule_sets() {
        for (id, pattern) in rules {
            let hir = syntax::parse(pattern).expect("pattern parses");
            if hir.properties().look_set().contains_word_unicode() {
                found.entry(id).or_default().push(set.clone());
            }
        }
    }
    let lines: Vec<String> = found.iter().map(|(id, sets)| format!("{id} (in {})", sets.join(", "))).collect();
    assert!(lines.is_empty(), "Unicode word boundary in a datapath pattern, write (?-u:\\b):\n{}", lines.join("\n"));
}

/// The permanent guard of FIX-NONASCII: on Latin-1, CJK, U+FFFD-only and mixed text, the lazy
/// DFA of every datapath set at every PL finishes the scan. Before the fix every set with a
/// Unicode `\b` gave up on the first non-ASCII byte: 1 MB cost 3.5 s in the PL3 prefilter
/// instead of 1.3 ms. On failure the message names the set, the input and the rules that give
/// up on their own.
#[test]
fn lazy_dfa_never_gives_up_on_non_ascii_text() {
    let inputs = nonascii_inputs();
    let mut gave_up = Vec::new();
    for (name, rules, budget) in datapath_rule_sets() {
        let patterns: Vec<&str> = rules.iter().map(|(_, p)| *p).collect();
        for (input, hay) in &inputs {
            if let Err(e) = lazy_dfa_finishes(&patterns, budget, hay) {
                let culprits: Vec<&str> = rules
                    .iter()
                    .filter(|(_, p)| lazy_dfa_finishes(&[p], budget, hay).is_err())
                    .map(|(id, _)| *id)
                    .collect();
                gave_up.push(format!("{name} on {input}: {e}; rules that give up alone: {}", culprits.join(", ")));
            }
        }
    }
    assert!(gave_up.is_empty(), "lazy DFA gives up on non-ASCII text:\n{}", gave_up.join("\n"));
}

/// Threshold of the cost test: a 1 MB scan of non-ASCII text must stay under 10 ms on the lazy
/// DFA. Enforced at HALF of it (as the cache budget above), so CI fails while a 2× margin is left.
const NONASCII_MS_PER_MB_LIMIT: f64 = 10.0 / 2.0;
/// A slower or busy machine scales every scan: the limit is also never below this multiple of
/// the same set's ASCII scan in the same run (measured: the non-ASCII scans take 0.8-1.5× of it).
const NONASCII_VS_ASCII_FACTOR: f64 = 4.0;

/// Cost of the scan the datapath performs (`RegexSet::matches`, the real crate, the real budget)
/// in ms per 1 MB: the best of up to three runs, stopping early once a run is far off the limit.
fn scan_ms(set: &regex::RegexSet, hay: &str, limit: f64) -> f64 {
    let mut best = f64::INFINITY;
    for _ in 0..3 {
        let t = Instant::now();
        std::hint::black_box(set.matches(std::hint::black_box(hay)));
        best = best.min(t.elapsed().as_secs_f64() * 1e3);
        if best <= limit || best > 20.0 * limit {
            break;
        }
    }
    best
}

/// The consequence measured, every datapath set and PL: ms per 1 MB of Latin-1, CJK, U+FFFD and
/// mixed text. Before the fix: 3541 ms for the PL3 prefilter, 1245 ms for the PL3 `sqli` set;
/// after: 1.3 and 1.5 ms (release, FIX-NONASCII.md).
#[test]
fn non_ascii_scan_costs_at_most_a_few_ms_per_mb() {
    let inputs = nonascii_inputs();
    let mut slow = Vec::new();
    for (name, patterns, budget) in datapath_sets() {
        let set = RegexSetBuilder::new(&patterns).dfa_size_limit(budget).build().expect("set compiles");
        let ascii = (0..3).map(|_| scan_ms(&set, &inputs[0].1, 0.0)).fold(f64::INFINITY, f64::min);
        let limit = NONASCII_MS_PER_MB_LIMIT.max(NONASCII_VS_ASCII_FACTOR * ascii);
        for (input, hay) in &inputs[1..] {
            let ms = scan_ms(&set, hay, limit);
            if ms > limit {
                slow.push(format!("{name} on {input}: {ms:.1} ms per MB (limit {limit:.1}, ASCII {ascii:.1})"));
            }
        }
    }
    assert!(slow.is_empty(), "non-ASCII text scanned off the lazy DFA:\n{}", slow.join("\n"));
}
