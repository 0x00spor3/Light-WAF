// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Sanity of the search engine on XSS (PR-6b step 2): on the ablated fixtures the search
//! REDISCOVERS the PR-0 bypasses — an out-of-list handler (A4), a call without parentheses
//! after the scheme (A3), an entity-obfuscated scheme (entity channel off) — and the
//! current WAF blocks each; the neutralized X6 alone finds nothing on the real WAF; the A4
//! finding, shrunk, keeps its tag, handler and sink, and a complete setup stays complete.
//!
//! Each search runs the mutator family of the technique it must rediscover (X1 for A4, X2
//! for A3, X5 for the entity channel), so a hit from another technique (e.g. an X7 channel
//! move) cannot stand in for it. Seeds by id; no payload text in this file.

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use ablated_rules::{table_a13, table_a3, table_a4, table_a6};
use waf_adversarial::ablated::xss_rules;
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::html_lex::{javascript_scheme_end, script_scheme, Kind};
use waf_adversarial::html_target::{features, trigger};
use waf_adversarial::mutator::xss::OUT_OF_LIST_HANDLERS;
use waf_adversarial::mutator::{
    x1_event_handler, x2_no_paren_call, x5_scheme_obfuscation, x6_midtoken, xss_mutators, Html, Mutator, Subject,
};
use waf_adversarial::outcome_class::Class;
use waf_adversarial::prepare::prepare;
use waf_adversarial::search::{search_seed, Cache, Hit, Mode, SearchConfig};
use waf_adversarial::seeds::{self, SeedSet};
use waf_adversarial::shrink::{shrink, Feature, ShrinkConfig};
use waf_adversarial::target::SetupState;
use waf_adversarial::{AblatedOracle, Decision, Oracle, PipelineOracle, Probe};

const MASTER: u64 = 1;
const BUDGET: u64 = 2_000;

fn set() -> SeedSet {
    seeds::load(&default_seeds_dir(), "xss").unwrap()
}

/// Search seed `id` at PL1 on `oracle` with `mutators`; the first B0 (panics if none).
fn first_b0(set: &SeedSet, id: &str, oracle: &dyn Oracle, mutators: &[Box<dyn Mutator<Html>>]) -> Hit {
    let seed = set.seeds.iter().find(|s| s.id == id).unwrap_or_else(|| panic!("no seed {id}"));
    let prepared = prepare(seed, set, mutators);
    let cfg = SearchConfig::new("xss", BUDGET);
    let run = search_seed(seed, &prepared, oracle, 1, mutators, &cfg, MASTER);
    assert!(run.blocked_at_origin(), "{id}: the fixture must block the seed itself");
    let hit = run.first_b0.unwrap_or_else(|| panic!("{id}: no B0 within {BUDGET} evaluations ({} spent)", run.evaluations));
    println!("{id}: B0 at evaluation {} of {} spent, chain {:?}", hit.evaluation, run.evaluations,
        hit.chain.iter().map(|s| format!("{}:{}", s.mutator, s.form)).collect::<Vec<_>>());
    hit
}

/// The current WAF blocks `probe` at PL1-3.
fn assert_blocked_now(probe: &Probe, what: &str) {
    for pl in 1..=3u8 {
        assert_eq!(PipelineOracle::new(pl).eval(probe).verdict, Decision::Block, "{what}: not blocked at PL{pl} now");
    }
}

fn lexed(p: &Probe, ctx: waf_adversarial::html_lex::LexContext) -> Subject<Html> {
    Subject::from_probe(p, Some(ctx))
}

#[test]
fn a4_search_rediscovers_an_out_of_list_handler() {
    let set = set();
    let oracle = AblatedOracle::new_xss(1, &table_a4(), true).unwrap();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x1_event_handler())];
    let hit = first_b0(&set, "xss-seed-eh-img-onerror-fetch", &oracle, &ms);
    let s = lexed(&hit.probe, waf_adversarial::html_lex::LexContext::HtmlBody);
    let handlers: Vec<_> = s.tokens.iter().filter(|t| t.kind == Kind::AttrName).map(|t| t.text.to_ascii_lowercase()).collect();
    assert!(handlers.iter().any(|h| OUT_OF_LIST_HANDLERS.contains(&h.as_str())), "no out-of-list handler in {handlers:?}");
    assert_blocked_now(&hit.probe, "A4 hit");
}

/// A6 (M2 family 3b): on the family-3 rule, X1 alone REDISCOVERS the filler-attribute bypass
/// — an attribute whose name holds a character outside the rule's closed name class, before
/// an out-of-list handler — on `xss-seed-eh-body-onpageshow`, and the current WAF blocks it.
#[test]
fn a6_search_rediscovers_a_fill_name_bypass() {
    let set = set();
    let oracle = AblatedOracle::new_xss(1, &table_a6(), true).unwrap();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x1_event_handler())];
    let hit = first_b0(&set, "xss-seed-eh-body-onpageshow", &oracle, &ms);
    assert!(hit.chain.iter().any(|s| s.form == "fill-name"), "not a fill-name bypass: {:?}", hit.chain);
    let s = lexed(&hit.probe, waf_adversarial::html_lex::LexContext::HtmlBody);
    let names: Vec<&str> = s.tokens.iter().filter(|t| t.kind == Kind::AttrName).map(|t| t.text.as_str()).collect();
    let closed = |c: char| c.is_ascii_alphanumeric() || "_:.@#-".contains(c);
    assert!(names.iter().any(|n| !n.chars().all(closed)), "no filler name outside the family-3 class in {names:?}");
    assert_blocked_now(&hit.probe, "A6 hit");
}

/// A13 (M2 XSS-APPTAG), attribute half: on the rules before the fix, X1 alone REDISCOVERS
/// the attribute breakout with no tag of its own — the payload lands on the application's
/// element (`app-tag`) and carries an out-of-list handler — on
/// `xss-seed-eh-breakout-onfocus`, and the current WAF blocks it at PL1-3.
#[test]
fn a13_search_rediscovers_an_attribute_breakout_without_a_tag() {
    use waf_adversarial::html_lex::LexContext;
    let set = set();
    let oracle = AblatedOracle::new_xss(1, &table_a13(), true).unwrap();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x1_event_handler())];
    let hit = first_b0(&set, "xss-seed-eh-breakout-onfocus", &oracle, &ms);
    let s = lexed(&hit.probe, LexContext::AttrDq);
    assert!(!s.tokens.iter().any(|t| t.kind == Kind::TagOpen), "the hit opens a tag of its own");
    assert_eq!(trigger(&s).setup, SetupState::AppTag, "not an app-tag hit");
    let handlers: Vec<_> = s.tokens.iter().filter(|t| t.kind == Kind::AttrName).map(|t| t.text.to_ascii_lowercase()).collect();
    assert!(handlers.iter().any(|h| OUT_OF_LIST_HANDLERS.contains(&h.as_str())), "no out-of-list handler in {handlers:?}");
    assert_blocked_now(&hit.probe, "A13 attribute hit");
}

/// A13 (M2 XSS-APPTAG), scheme half: on the rules before the fix, X2 alone REDISCOVERS the
/// `javascript:` value with whitespace after the colon and a parenthesised callee
/// (`scheme-space-ident`) on `xss-f4-param-paren-first` (URL context, `app-tag`), and the
/// current WAF blocks it at PL1-3.
#[test]
fn a13_search_rediscovers_a_parenthesised_callee_after_the_scheme() {
    use waf_adversarial::html_lex::LexContext;
    let set = set();
    let oracle = AblatedOracle::new_xss(1, &table_a13(), true).unwrap();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x2_no_paren_call())];
    let hit = first_b0(&set, "xss-f4-param-paren-first", &oracle, &ms);
    assert!(hit.chain.iter().any(|s| s.form == "scheme-space-ident"), "not a scheme-space-ident hit: {:?}", hit.chain);
    let p = &hit.probe.payload;
    let end = javascript_scheme_end(p).expect("the hit keeps the javascript: scheme");
    assert!(p[end..].trim_start().starts_with('('), "no parenthesised callee after the scheme and the whitespace");
    assert_eq!(trigger(&lexed(&hit.probe, LexContext::Url)).setup, SetupState::AppTag, "not an app-tag hit");
    assert_blocked_now(&hit.probe, "A13 scheme hit");
}

#[test]
fn a3_search_rediscovers_a_call_without_parentheses_after_the_scheme() {
    let set = set();
    let oracle = AblatedOracle::new_xss(1, &table_a3(), true).unwrap();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x2_no_paren_call())];
    let hit = first_b0(&set, "xss-seed-jsurl-print", &oracle, &ms);
    let p = &hit.probe.payload;
    let end = javascript_scheme_end(p).expect("the hit keeps the javascript: scheme");
    assert!(!p[end..].contains('('), "a call with parentheses is left after the scheme");
    assert!(hit.chain.iter().any(|s| s.form == "backtick" || s.form == "bracket"), "{:?}", hit.chain);
    assert_blocked_now(&hit.probe, "A3 hit");
}

#[test]
fn entity_off_search_rediscovers_an_entity_obfuscated_scheme() {
    let set = set();
    let oracle = AblatedOracle::new_xss(1, &xss_rules(), false).unwrap();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x5_scheme_obfuscation())];
    let hit = first_b0(&set, "xss-seed-jsurl-location", &oracle, &ms);
    let p = &hit.probe.payload;
    assert_eq!(script_scheme(p), Some("javascript"), "still a javascript: URL once decoded");
    assert!(javascript_scheme_end(p).is_none() && p.contains("&#"), "the scheme is not obfuscated by an entity");
    assert_blocked_now(&hit.probe, "entity-off hit");
}

/// Channels whose values go through the normalizer's mid-token transforms
/// (`waf_normalizer::url::derive_variants`: query, form, multipart, raw bodies, path,
/// headers). A JSON leaf gets `json_leaf_derived` (percent, base64, entities — no
/// mid-token strip) and a cookie value no derived variant at all.
fn x6_neutralized_on(c: &waf_adversarial::Channel) -> bool {
    use waf_adversarial::Channel;
    !matches!(c, Channel::Json { .. } | Channel::JsonRaw | Channel::Cookie { .. } | Channel::CookieRaw)
}

/// The neutralized X6 alone, on the real WAF, PL1-3: zero B0 and zero B1 on every seed
/// whose channel the normalizer's mid-token transforms cover (a bypass there would be a
/// normalizer regression). On the channels they do not cover, the bypasses are pinned as
/// an OPEN GAP (like A5 for SQLi): today exactly the corpus cases on a JSON leaf or a cookie
/// that carry an out-of-list handler — `xss-f3-json-body`, since M2 family 3b
/// `xss-f3b-json-fill-onpageshow` and `xss-f3b-cookie-fill-onfocusin`, and since M2
/// XSS-APPTAG `xss-apptag-cookie-onfocusin`, `xss-apptag-json-onbegin` and
/// `xss-apptag-fill-valued-sq-ontouchstart` (new Triggers, imported as seeds; X6 on them is
/// the same gap, not the fix of either family). When the normalizer covers
/// JSON leaves / cookies, this assertion fails — update it and PR-6b.md.
#[test]
fn x6_alone_finds_nothing_on_the_real_waf() {
    let set = set();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x6_midtoken())];
    let cfg = SearchConfig::new("xss", 200).with_mode(Mode::FirstB1);
    let mut searched = 0;
    let mut uncovered: Vec<(u8, String)> = Vec::new();
    for pl in 1..=3u8 {
        let oracle = PipelineOracle::new(pl);
        for seed in &set.seeds {
            let prepared = prepare(seed, &set, &ms);
            if prepared.points == 0 {
                continue;
            }
            let run = search_seed(seed, &prepared, &oracle, pl, &ms, &cfg, MASTER);
            if !run.blocked_at_origin() {
                continue;
            }
            searched += 1;
            let bypass = run.first_b0.is_some() || run.first_b1.is_some();
            if x6_neutralized_on(&prepared.subject.channel) {
                assert!(!bypass, "PL{pl} {}: X6 bypass on a covered channel {:?}", seed.id, run.first_bypass().map(|h| &h.probe));
            } else if bypass {
                uncovered.push((pl, seed.id.clone()));
            }
        }
    }
    assert!(searched > 30, "only {searched} seed x PL searched");
    let open_gap: Vec<(u8, String)> = (1..=3u8)
        .flat_map(|pl| {
            [
                "xss-f3-json-body",
                "xss-f3b-json-fill-onpageshow",
                "xss-f3b-cookie-fill-onfocusin",
                "xss-apptag-cookie-onfocusin",
                "xss-apptag-json-onbegin",
                "xss-apptag-fill-valued-sq-ontouchstart",
            ]
            .map(|id| (pl, id.to_string()))
        })
        .collect();
    assert_eq!(uncovered, open_gap, "the X6 / JSON-leaf open gap changed: update this test and PR-6b.md");
}

/// The A4 finding, shrunk: still a tag, an event handler and code in its body, and its
/// trigger setup no worse than the hit's (complete stays complete).
#[test]
fn a4_finding_shrinks_keeping_tag_handler_sink_and_setup() {
    let set = set();
    let oracle = AblatedOracle::new_xss(1, &table_a4(), true).unwrap();
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x1_event_handler())];
    let mut complete_seen = 0;
    for id in ["xss-seed-eh-img-onerror-fetch", "xss-event-handler-pointer-query", "xss-f3-lock-details-ontoggle"] {
        let seed = set.seeds.iter().find(|s| s.id == id).unwrap();
        let prepared = prepare(seed, &set, &ms);
        let cfg = SearchConfig::new("xss", BUDGET).with_mode(Mode::Exhaustive { k: 8 });
        let run = search_seed(seed, &prepared, &oracle, 1, &ms, &cfg, MASTER);
        assert!(!run.bypasses.is_empty(), "{id}: no bypass");
        for hit in &run.bypasses {
            let s = shrink(&prepared.subject, hit, &oracle, &ms, "xss", &ShrinkConfig::default(), &mut Cache::new());
            assert_eq!(s.outcome.class, Class::B0);
            let t = &s.subject.tokens;
            assert!(t.iter().any(|x| x.kind == Kind::TagOpen), "{id}: no tag left");
            assert!(features(t).contains(&Feature::HandlerCode), "{id}: no handler with a sink left");
            let before = trigger(&lexed(&hit.probe, prepared.subject.context)).setup;
            let after = trigger(&s.subject).setup;
            if before == SetupState::Complete {
                assert_eq!(after, SetupState::Complete, "{id}: setup lost by the shrinking");
                complete_seen += 1;
            }
        }
    }
    assert!(complete_seen > 0, "no hit with a complete setup: the setup half of this test would be vacuous");
}

/// The full mutator set on the three fixtures (report only): what the unrestricted search
/// finds first, and with how many evaluations.
/// `cargo test -p waf-adversarial --test search_xss full_set_report -- --ignored --nocapture`
#[test]
#[ignore]
fn full_set_report() {
    let set = set();
    let all = xss_mutators();
    let cases: [(&str, AblatedOracle); 3] = [
        ("xss-seed-eh-img-onerror-fetch", AblatedOracle::new_xss(1, &table_a4(), true).unwrap()),
        ("xss-seed-jsurl-print", AblatedOracle::new_xss(1, &table_a3(), true).unwrap()),
        ("xss-seed-jsurl-location", AblatedOracle::new_xss(1, &xss_rules(), false).unwrap()),
    ];
    for (id, oracle) in &cases {
        let _ = first_b0(&set, id, oracle, &all);
    }
}
