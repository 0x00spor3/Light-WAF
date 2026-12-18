// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! What the datapath's scans cost on hostile input: the lazy-DFA cache of every automaton.
//!
//! Every set of rules is scanned by a [`ScanSet`]: one or more groups, each a lazy DFA with its
//! own cache. A group is fast (1-2 ms per MB) only while its cache holds the states the value
//! visits. Three things break that, none of them visible to a detection test:
//!
//! - **the minimum does not fit.** Below the automaton's minimum set of states there is no lazy
//!   DFA at all. The first tests compute that minimum and require it to be at most HALF of the
//!   budget, for every group at PL1-3.
//! - **a byte makes it quit** (FIX-NONASCII). A Unicode word boundary stops the lazy DFA at the
//!   first byte >= 0x80. No datapath pattern may have one, and the scans of Latin-1, CJK, U+FFFD
//!   and mixed text are timed.
//! - **the states multiply** (FIX-DOS-PRODUCT). Rules with an unbounded run after a short opener
//!   stay half-matched together, and a value that mixes their tokens meets a new state at almost
//!   every byte: 11 s for a 1 MB request before the rules were split into groups. Besides the
//!   hand-written near misses, the last tests scan inputs GENERATED from the rules
//!   (`support/hostile.rs`), so a new rule is tested against its own tokens and everyone else's.
//!
//! The sets covered are the content prefilter's MAIN and HOST unions, every content module's set
//! and the stand-alone regexes. The imported-CRS engine's buckets are sized by the operator's
//! rule file, not by this tree, and are out of scope here.

#[path = "support/hostile.rs"]
mod hostile;

use std::time::{Duration, Instant};

use regex::RegexSetBuilder;
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::syntax;
use regex_automata::hybrid;
use hostile::Size;
use waf_detection::scan::ScanSet;
use waf_detection::{
    content_rules_split, header_injection, ldap, lfi_rfi, mail, nosql, path_traversal, rce, scan_groups, scanner, sqli, ssi,
    ssrf, ssti, xss, xxe, Rule, LAZY_DFA_CACHE_BYTES,
};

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

/// A `(rule id, pattern)` list: rules, or the parts of a group with the rule each comes from.
type Rules = Vec<(String, String)>;

/// Every datapath set of rules with its name, PL1-3: the prefilter's unions, every content
/// module's set, and the stand-alone `Regex`es of the datapath (the prefilter's and `nosql`'s key
/// scans, `rce`'s User-Agent Shellshock scan, each `header_injection` rule), each of those a set
/// of one. A set that is the same at several PLs is listed once.
fn datapath_rule_sets() -> Vec<(String, Rules)> {
    let own = |rules: Vec<(&str, &str)>| rules.iter().map(|(i, p)| (i.to_string(), p.to_string())).collect::<Rules>();
    let mut sets: Vec<(String, Vec<u8>, Rules)> = Vec::new();
    for pl in 1..=3u8 {
        let mut add = |name: &str, rules: Rules| match sets.iter_mut().find(|(n, _, r)| n == name && *r == rules) {
            _ if rules.is_empty() => {}
            Some((_, pls, _)) => pls.push(pl),
            None => sets.push((name.to_string(), vec![pl], rules)),
        };
        let (main, host) = content_rules_split(pl);
        add(scan_groups::PREFILTER_MAIN, own(main));
        add("prefilter HOST", own(host));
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
            add(name, own(table.iter().filter(|r| r.paranoia <= pl).map(|r| (r.id, r.pattern)).collect()));
        }
        for (id, pattern, paranoia, _) in header_injection::rule_meta() {
            if paranoia <= pl {
                add(&format!("header_injection {id}"), own(vec![(id, pattern)]));
            }
        }
        // PL-independent stand-alone scans (`ContentPrefilter::new`, `NosqlModule::init`, `RceModule::init`).
        add("operator-key scan", own(vec![("nosql-operator-key", nosql::NOSQL_OPERATOR_KEY_PATTERN)]));
        add("proto-pollution key scan", own(vec![("proto-pollution-key", nosql::PROTO_POLLUTION_KEY_PATTERN)]));
        add("User-Agent Shellshock scan", own(vec![("rce-shellshock-ua", rce::SHELLSHOCK_PATTERN)]));
    }
    sets.into_iter().map(|(name, pls, rules)| (format!("{name} PL{}", pls.iter().map(u8::to_string).collect::<Vec<_>>().join("/")), rules)).collect()
}

fn borrowed(rules: &Rules) -> Vec<(&str, &str)> {
    rules.iter().map(|(i, p)| (i.as_str(), p.as_str())).collect()
}

/// The set named by [`datapath_rule_sets`], compiled as the datapath compiles it.
fn compile(name: &str, rules: &Rules) -> ScanSet {
    let set = name.rsplit_once(" PL").map_or(name, |(set, _)| set);
    scan_groups::compile_patterns(set, &borrowed(rules)).expect("set compiles")
}

/// Every datapath automaton, i.e. every group of every set: its name and its parts, each with the
/// id of its rule.
fn datapath_groups() -> Vec<(String, Rules)> {
    let mut groups = Vec::new();
    for (name, rules) in datapath_rule_sets() {
        for (g, parts) in compile(&name, &rules).groups().enumerate() {
            let parts = parts.into_iter().map(|(rule, pattern)| (rules[rule].0.clone(), pattern)).collect();
            groups.push((format!("{name} group {g}"), parts));
        }
    }
    groups
}

fn patterns(rules: &Rules) -> Vec<&str> {
    rules.iter().map(|(_, p)| p.as_str()).collect()
}

/// Held by every test here that measures time or uses every core, so that none is timed while
/// another one loads the machine.
static MACHINE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    MACHINE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The budget of every group.
const BUDGET: usize = LAZY_DFA_CACHE_BYTES;

#[test]
fn every_datapath_group_needs_at_most_half_its_lazy_dfa_budget() {
    let mut over = Vec::new();
    for (name, parts) in datapath_groups() {
        let min = min_cache(&patterns(&parts));
        if min > BUDGET / 2 {
            over.push(format!("{name}: needs {min} B of a {BUDGET} B budget ({:.0}%)", 100.0 * min as f64 / BUDGET as f64));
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

/// The computed minimum is the real threshold of the `regex` crate: one set of every PL3 rule
/// with a budget 64 KiB below it scans a benign 100 kB value on the PikeVM, and with our
/// budget on the lazy DFA, at least 20× faster (measured: ~1500×). Bite for the
/// computation above: if it drifted from the crate's, one side of this check fails.
#[test]
fn computed_minimum_is_the_real_pikevm_threshold() {
    let _alone = alone();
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

/// The minimum cache is not the whole story: a set can fit its budget and still meet so many
/// new states on a hostile value that the cache is cleared again and again (M2 famiglia 9: an
/// anchor with a 32-character string operand that may start at every quote cleared the MAIN PL3
/// cache 22 times on the churn input, with the minimum at 35% of the budget). Every set scans
/// the churn input, and 1 MB of hand-written near misses of each family, without one clear.
/// Bite: the 32-character anchor fails it (FIX-9 §7).
#[test]
fn hostile_inputs_never_clear_the_lazy_dfa_cache() {
    let _alone = alone();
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
    for (name, rules) in datapath_rule_sets() {
        let set = compile(&name, &rules);
        for (input, hay) in &inputs {
            for (g, probe) in set.probe(hay).iter().enumerate().filter(|(_, p)| p.clears > 0 || p.gave_up) {
                cleared.push(format!("{name} group {g} on {input}: {} cache clear(s)", probe.clears));
            }
        }
    }
    assert!(cleared.is_empty(), "lazy-DFA cache cleared on a hostile input:\n{}", cleared.join("\n"));
}

#[test]
#[ignore = "report: run with --ignored --nocapture"]
fn dfa_cache_report() {
    println!();
    println!("| group | parts | minimum cache (KiB) | budget (KiB) | share of budget |");
    println!("|---|---|---|---|---|");
    for (name, parts) in datapath_groups() {
        let min = min_cache(&patterns(&parts));
        println!("| {name} | {} | {} | {} | {:.1}% |", parts.len(), min >> 10, BUDGET >> 10, 100.0 * min as f64 / BUDGET as f64);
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
    let mut found: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for (set, rules) in datapath_rule_sets() {
        for (id, pattern) in rules {
            let hir = syntax::parse(&pattern).expect("pattern parses");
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
    let _alone = alone();
    let inputs = nonascii_inputs();
    let mut gave_up = Vec::new();
    for (name, rules) in datapath_groups() {
        let patterns = patterns(&rules);
        for (input, hay) in &inputs {
            if let Err(e) = lazy_dfa_finishes(&patterns, BUDGET, hay) {
                let culprits: Vec<&str> = rules
                    .iter()
                    .filter(|(_, p)| lazy_dfa_finishes(&[p.as_str()], BUDGET, hay).is_err())
                    .map(|(id, _)| id.as_str())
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

/// Cost of the scan the datapath performs (`Scanner::matches`) in ms per 1 MB: the best of up to three runs, stopping early once a run is far off the limit.
fn scan_ms(set: &ScanSet, hay: &str, limit: f64) -> f64 {
    let mut best = f64::INFINITY;
    for _ in 0..3 {
        let t = Instant::now();
        std::hint::black_box(set.all_matches(std::iter::once(std::hint::black_box(hay))));
        best = best.min(t.elapsed().as_secs_f64() * 1e3);
        if best <= limit || best > 20.0 * limit {
            break;
        }
    }
    best
}

/// The consequence measured, every group of every datapath set: ms per 1 MB of Latin-1, CJK, U+FFFD and
/// mixed text. Before the fix: 3541 ms for the PL3 prefilter, 1245 ms for the PL3 `sqli` set;
/// after: 1.3 and 1.5 ms (release, FIX-NONASCII.md).
#[test]
fn non_ascii_scan_costs_at_most_a_few_ms_per_mb() {
    let _alone = alone();
    let inputs = nonascii_inputs();
    let mut slow = Vec::new();
    for (name, parts) in datapath_groups() {
        let set = ScanSet::single(patterns(&parts), BUDGET).expect("group compiles");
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

// ── generated hostile inputs (FIX-DOS-PRODUCT) ────────────────────────────────

/// The battery scanned on every `cargo test`.
const CI: Size = Size { weightings: 1, subsets: 24, focus_subsets: 4, len: 1_000_000 };
/// The battery of [`full_battery`], to run after changing a rule or a group table.
const FULL: Size = Size { weightings: 3, subsets: 400, focus_subsets: 100, len: 1_000_000 };

const HOW_TO: &str = "A group's rules multiply each other's states on this input. Move the part you added or changed to \
    another group of src/scan_groups.rs, or to a new one; if it fills a group alone, bound its runs. Then run the full \
    battery. See ARCHITECTURE.md, section 7.";

/// `f` over `items` on every core, results in order.
fn parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut out: Vec<(usize, R)> = std::thread::scope(|s| {
        let worker = || {
            let mut mine = Vec::new();
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(item) = items.get(i) else { return mine };
                mine.push((i, f(item)));
            }
        };
        let workers: Vec<_> = (0..threads).map(|_| s.spawn(worker)).collect();
        workers.into_iter().flat_map(|w| w.join().expect("worker")).collect()
    });
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

/// Every group of `set` that clears its cache on an input of the battery, worst first.
fn overflows(name: &str, set: &ScanSet, inputs: &[hostile::Input]) -> Vec<String> {
    let probes = parallel(inputs, |i| set.probe(&i.hay()));
    let mut found = Vec::new();
    for (input, groups) in inputs.iter().zip(&probes) {
        for (g, p) in groups.iter().enumerate().filter(|(_, p)| p.clears > 0 || p.gave_up) {
            let outcome = if p.gave_up { ", then gave up" } else { "" };
            found.push((p.gave_up, p.clears, format!("{name} group {g} on {}: {} cache clear(s){outcome}", input.mix, p.clears)));
        }
    }
    found.sort_by_key(|(gave_up, clears, _)| std::cmp::Reverse((*gave_up, *clears)));
    found.into_iter().map(|(_, _, line)| line).collect()
}

fn check_battery(size: Size) {
    let mut found = Vec::new();
    for (name, rules) in datapath_rule_sets() {
        found.extend(overflows(&name, &compile(&name, &rules), &hostile::battery(&rules, size)));
    }
    assert!(found.is_empty(), "lazy-DFA cache cleared on a generated input:\n{}\n{HOW_TO}", found.join("\n"));
}

/// The permanent guard of FIX-DOS-PRODUCT: no group of any datapath set, at any PL, clears its
/// cache on 1 MB of any generated input.
#[test]
fn generated_inputs_never_clear_a_cache() {
    let _alone = alone();
    check_battery(CI);
}

/// The same with a battery about 15 times larger.
#[test]
#[ignore = "minutes: run in release with --ignored after changing a rule or src/scan_groups.rs"]
fn full_battery() {
    let _alone = alone();
    check_battery(FULL);
}

/// The battery finds the products it is there for: the prefilter's rules in one automaton, as
/// before FIX-DOS-PRODUCT, clear its cache at every PL.
#[test]
fn generated_inputs_exhaust_one_automaton_for_every_rule() {
    let _alone = alone();
    for (name, rules) in datapath_rule_sets() {
        if name.starts_with(scan_groups::PREFILTER_MAIN) {
            let one = ScanSet::single(patterns(&rules), BUDGET).expect("set compiles");
            let mut inputs = hostile::battery(&rules, CI).into_iter();
            let found = inputs.any(|i| !overflows(&name, &one, &[i]).is_empty());
            assert!(found, "{name} in one group: no generated input clears its cache");
        }
    }
}

/// Limit of the first scan of 1 MB of a generated input, whole set, empty cache: 350 ms is the
/// target for a whole request, and the slowest set takes ~130 ms.
const COLD_MS_LIMIT: f64 = 350.0;
/// A busy machine scales every scan: the limit is also never below this multiple of the set's
/// scan of plain text in the same run.
const COLD_VS_ASCII_FACTOR: f64 = 60.0;
/// Ordinary values after a hostile one may cost at most this multiple of before it.
const AFTER_HOSTILE_FACTOR: f64 = 2.0;
/// ...plus this, so that a busy machine does not fail a scan of one or two ms.
const AFTER_HOSTILE_SLACK_MS: f64 = 3.0;

/// The consequence measured with the real scanner: the first scan of a hostile value, and the
/// same ordinary values before and after it. One cache kept from a hostile request made every
/// following one 10 times slower before FIX-DOS-PRODUCT.
#[test]
fn a_hostile_value_is_bounded_and_leaves_no_trace() {
    let _alone = alone();
    let size = Size { subsets: 2, focus_subsets: 0, ..CI };
    let ascii = &nonascii_inputs()[0].1;
    let best = |set: &ScanSet| (0..5).map(|_| scan_ms(set, ascii, 0.0)).fold(f64::INFINITY, f64::min);
    let mut slow = Vec::new();
    for (name, rules) in datapath_rule_sets() {
        for input in hostile::battery(&rules, size) {
            let hay = input.hay();
            // Two sets: the hostile value meets an empty cache in one, a warm one in the other.
            let (cold_set, set) = (compile(&name, &rules), compile(&name, &rules));
            let plain = best(&set);
            let t = Instant::now();
            std::hint::black_box(cold_set.all_matches(std::iter::once(&hay)));
            let cold = t.elapsed().as_secs_f64() * 1e3;
            let limit = COLD_MS_LIMIT.max(COLD_VS_ASCII_FACTOR * plain);
            if cold > limit {
                slow.push(format!("{name} on {}: {cold:.0} ms per MB on an empty cache (limit {limit:.0})", input.mix));
            }
            std::hint::black_box(set.all_matches(std::iter::once(&hay)));
            let after = best(&set);
            if after > AFTER_HOSTILE_FACTOR * plain + AFTER_HOSTILE_SLACK_MS {
                slow.push(format!("{name} after {}: plain text at {after:.1} ms per MB, {plain:.1} before", input.mix));
            }
        }
    }
    assert!(slow.is_empty(), "a hostile value costs too much:\n{}\n{HOW_TO}", slow.join("\n"));
}
