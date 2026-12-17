// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `AblatedOracle`: fidelity to the real `sqli` module, and sanity of the ablated
//! fixtures on their PR-0 bypasses (the bridge to PR-4: the search must rediscover them).

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use ablated_rules::*;
use waf_adversarial::ablated::{
    collapse_sql_block_comments as current_block_collapse, collapse_sql_comments as current_collapse, sqli_rules, xss_rules,
    MODULE, MODULE_XSS,
};
use waf_adversarial::{AblatedOracle, Channel, Decision, Oracle, OutcomeClass, PipelineOracle, Probe};
use waf_corpus::{cases, FieldRef, Harness, Module, Prepared, RECOMMENDED_SEVERITY};

/// A request that never reaches inspection is reported by the ablated oracle exactly as
/// by the real one: connection-phase reject and normalization failure stay distinct
/// (verdict, rule id, `normalization_failed`, class). Over the whole corpus (which has
/// smuggling rejects but no normalization failure) plus requests over the default
/// defensive limits, PL1-3; both kinds must occur, or the check would be vacuous.
#[test]
fn not_inspected_requests_match_pipeline_oracle() {
    let too_many_params: String = (0..150).map(|i| format!("p{i}=1")).collect::<Vec<_>>().join("&");
    let too_deep_json = format!("{}1{}", "[".repeat(30), "]".repeat(30));
    let too_long_header = "a".repeat(9_000);
    let corpus = cases::all();
    let mut fields: Vec<(&str, FieldRef<'_>)> = corpus.iter().map(|c| (c.id, FieldRef::from(&c.field))).collect();
    fields.push(("over-max-params", FieldRef::RawQuery(&too_many_params)));
    fields.push(("over-max-json-depth", FieldRef::JsonBody(&too_deep_json)));
    fields.push(("over-max-header-size", FieldRef::Header { name: "x-long", value: &too_long_header }));

    let (mut rejected, mut norm_failed) = (0, 0);
    let mut diffs = Vec::new();
    for pl in 1..=3u8 {
        let harness = Harness::new(pl, RECOMMENDED_SEVERITY);
        let real = PipelineOracle::new(pl);
        let ablated = AblatedOracle::new(pl, &sqli_rules(), Some(current_collapse)).unwrap();
        for &(id, field) in &fields {
            match harness.prepare(field) {
                Prepared::Ready(_) => continue,
                Prepared::Rejected(_) => rejected += 1,
                Prepared::NormalizationFailed(_) => norm_failed += 1,
            }
            let (want, got) = (real.eval_field(field), ablated.eval_field(field));
            let same = got.verdict == want.verdict
                && got.rules == want.rules
                && got.score == want.score
                && got.normalization_failed == want.normalization_failed
                && got.class() == want.class();
            if !same {
                diffs.push(format!("[{id}] PL{pl}:\n  ablated = {got:?}\n  real    = {want:?}"));
            }
        }
    }
    assert!(rejected > 0 && norm_failed > 0, "rejected {rejected}, normalization failed {norm_failed}");
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// With the CURRENT table and the collapse on, the emulation fires exactly the `sqli`
/// rules the real module fires (contributions filtered by module), on every SQLi corpus
/// case (Triggers, Clean, ExpectedMiss) × PL1-3.
#[test]
fn ablated_oracle_is_faithful_to_real_sqli_module() {
    let sqli: Vec<_> = cases::all().into_iter().filter(|c| c.module == Module::Sqli).collect();
    assert!(!sqli.is_empty());
    let table = sqli_rules();
    let mut diffs = Vec::new();
    let mut fired = 0;
    for pl in 1..=3u8 {
        let real = PipelineOracle::new(pl);
        let emulated = AblatedOracle::new(pl, &table, Some(current_collapse)).expect("SQLI_RULES compile");
        for case in &sqli {
            let field = FieldRef::from(&case.field);
            let want = real.eval_field(field);
            let got = emulated.eval_field(field);
            let (want, got) = (want.module_rules(MODULE), got.module_rules(MODULE));
            fired += usize::from(!want.is_empty());
            if want != got {
                let missing: Vec<_> = want.iter().filter(|r| !got.contains(r)).collect();
                let extra: Vec<_> = got.iter().filter(|r| !want.contains(r)).collect();
                diffs.push(format!(
                    "[{}] PL{pl}: missing {missing:?}, extra {extra:?} (real {want:?}, emulated {got:?})",
                    case.id
                ));
            }
        }
    }
    // Guard against a vacuous pass (e.g. both sides firing nothing).
    assert!(fired > 100, "only {fired} real sqli firings: the fidelity check would be vacuous");
    assert!(diffs.is_empty(), "ablated emulation diverges from the real sqli module:\n{}", diffs.join("\n"));
}

/// The emulation's collapse switch works: `UNION/**/SELECT` (G-1 control) needs it.
#[test]
fn collapse_switch_controls_block_comment_evasion() {
    let probe = Probe::new(Channel::query("id"), "1 UNION/**/SELECT 1,2");
    let on = AblatedOracle::new(1, &sqli_rules(), Some(current_collapse)).unwrap().eval(&probe);
    let off = AblatedOracle::new(1, &sqli_rules(), None).unwrap().eval(&probe);
    assert!(on.module_rules(MODULE).contains(&"sqli-union-select"), "collapse on: {on:?}");
    assert!(!off.module_rules(MODULE).contains(&"sqli-union-select"), "collapse off: {off:?}");
}

// ── fixture sanity: ablated rule → B0 on its bypass, current rule → caught ───────

/// On `probe`: the ablated oracle (table + collapse) fires no `sqli` rule at all at
/// PL1-3 (B0 for the module), while the real pipeline fires `rule` and blocks at T.
fn assert_ablated_b0_current_blocks(probe: &Probe, table: &[waf_adversarial::AblatedRule], rule: &str) {
    for pl in 1..=3u8 {
        let ablated = AblatedOracle::new(pl, table, Some(current_collapse)).unwrap().eval(probe);
        assert!(
            ablated.module_rules(MODULE).is_empty(),
            "{probe:?} PL{pl}: ablated table should be B0 for sqli, fired {:?}",
            ablated.module_rules(MODULE)
        );
        assert_eq!(ablated.class(), OutcomeClass::B0, "{probe:?} PL{pl}: ablated {ablated:?}");
        let current = PipelineOracle::new(pl).eval(probe);
        assert!(current.module_rules(MODULE).contains(&rule), "{probe:?} PL{pl}: current misses {rule}: {current:?}");
        assert_eq!(current.verdict, Decision::Block, "{probe:?} PL{pl}: current does not block: {current:?}");
    }
}

#[test]
fn a1_union_select_fixture_misses_pr0_bypasses() {
    for payload in ["1 UNION(SELECT 1,2)", "1 UNION DISTINCT SELECT 1,2"] {
        assert_ablated_b0_current_blocks(&Probe::new(Channel::query("id"), payload), &table_a1(), "sqli-union-select");
    }
}

#[test]
fn a2_tautology_fixture_misses_pr0_bypasses() {
    for payload in ["' OR 'ab'='ab", "' OR 2 BETWEEN 1 AND 3-- -"] {
        assert_ablated_b0_current_blocks(&Probe::new(Channel::query("id"), payload), &table_a2(), "sqli-tautology-or");
    }
}

#[test]
fn pre_e2_tautology_fixture_misses_e2_bypasses() {
    for payload in ["1 OR 1<2", "1 OR 1 LIKE 1"] {
        assert_ablated_b0_current_blocks(&Probe::new(Channel::query("q"), payload), &table_pre_e2(), "sqli-tautology-or");
    }
}

/// A5: with the pre-fix collapse (block comments only) the line-comment separator is a
/// B0. M2 famiglia 5 CLOSED the gap (`fix/sec-famiglia-5`): the current pipeline collapses
/// a line comment followed by a line break, so `sqli-union-select` fires at PL1-3. Until
/// then this half was pinned as an OPEN GAP; it is pinned as CLOSED now.
#[test]
fn a5_line_comment_collapse_fixture_and_closed_gap() {
    let probe = Probe::new(Channel::RawQuery, "id=1%20UNION%23x%0aSELECT%201,2");
    for pl in 1..=3u8 {
        let ablated = AblatedOracle::new(pl, &sqli_rules(), Some(collapse_sql_block_comments)).unwrap().eval(&probe);
        assert!(ablated.module_rules(MODULE).is_empty(), "PL{pl}: A5 should be B0 for sqli: {ablated:?}");
        let current = PipelineOracle::new(pl).eval(&probe);
        assert!(
            current.module_rules(MODULE).contains(&"sqli-union-select"),
            "PL{pl}: the line-comment gap is OPEN again ({current:?}): M2 famiglia 5 regressed"
        );
        assert_eq!(current.verdict, Decision::Block, "PL{pl}: {current:?}");
        // The faithful emulation (current collapse) agrees with the pipeline.
        let emulated = AblatedOracle::new(pl, &sqli_rules(), Some(current_collapse)).unwrap().eval(&probe);
        assert!(emulated.module_rules(MODULE).contains(&"sqli-union-select"), "PL{pl}: {emulated:?}");
    }
    // The verbatim A5 copy still equals the block-comment collapse, which famiglia 5 left
    // untouched (the line comments are a separate function).
    for s in ["UNION/**/SELECT", "a/*x*/b/*y", "no comment", "/*/", "x/**/"] {
        assert_eq!(collapse_sql_block_comments(s), current_block_collapse(s), "{s:?}");
    }
    // The line-comment collapse: only a comment FOLLOWED by a line break is collapsed.
    for (s, want) in [
        ("1 UNION#x\nSELECT 1", Some("1 UNION SELECT 1")),
        ("1 UNION-- x\r\nSELECT 1", Some("1 UNION SELECT 1")),
        ("1 UNION--x\rSELECT 1", Some("1 UNION SELECT 1")),
        // FIX-CANON R1: the multipart fallback's framing marker ends a comment, an invalid
        // byte (U+FFFD) does not.
        ("1 UNION#x\u{FFFE}SELECT 1", Some("1 UNION SELECT 1")),
        ("1 UNION#x\u{FFFD}SELECT 1", None),
        ("' OR 1=1-- -", None),
        ("C# vs F#", None),
        ("UNION/**/SELECT#a\nb", Some("UNION SELECT b")),
    ] {
        assert_eq!(current_collapse(s).as_deref(), want, "{s:?}");
    }
}

/// A9 (M2 famiglia 8): on every Trigger of the family's corpus block (`sqli-f8-*`, query /
/// form / JSON, numeric context and breakout), the fixture — the four rules as on `main`
/// before the fix — does NOT fire the case's rule, at every PL from the case's `min_pl`,
/// and the current pipeline does. No mutator generates these forms yet (S11), so the
/// corpus is the evidence instead of a search. Before the fix the second half failed:
/// the current table was the fixture.
#[test]
fn a9_glued_keyword_fixture_misses_family8_cases() {
    let triggers: Vec<_> = cases::all()
        .into_iter()
        .filter(|c| c.id.starts_with("sqli-f8-") && c.expect == waf_corpus::Expect::Triggers)
        .collect();
    assert!(triggers.len() >= 20, "only {} family-8 Triggers: the check would be vacuous", triggers.len());
    let mut checked = 0;
    for pl in 1..=3u8 {
        let ablated = AblatedOracle::new(pl, &table_a9(), Some(current_collapse)).unwrap();
        let current = PipelineOracle::new(pl);
        for case in triggers.iter().filter(|c| c.min_pl <= pl) {
            let [rule] = case.rules else { panic!("[{}] names one rule", case.id) };
            let field = FieldRef::from(&case.field);
            let a = ablated.eval_field(field);
            assert!(!a.module_rules(MODULE).contains(rule), "[{}] PL{pl}: A9 already fires {rule}: {a:?}", case.id);
            let c = current.eval_field(field);
            assert!(c.module_rules(MODULE).contains(rule), "[{}] PL{pl}: current misses {rule}: {c:?}", case.id);
            checked += 1;
        }
    }
    println!("A9: {checked} case x PL rows, the fixture misses each case's rule and the pipeline fires it");
}

/// A10 (M2 famiglia 9): on every Trigger of the family's corpus block (`sqli-f9-*`: an
/// operator after a constant predicate in the middle of the value), the fixture — the four
/// rules as on `main` before the fix — does NOT fire the case's rule, at every PL from the
/// case's `min_pl`, and the current pipeline does. The search-side evidence is
/// `search.rs::a10_operator_after_constant_predicate_rediscovered`. Before the fix the
/// second half failed: the current table was the fixture.
#[test]
fn a10_constant_predicate_anchor_fixture_misses_family9_cases() {
    let triggers: Vec<_> = cases::all()
        .into_iter()
        .filter(|c| c.id.starts_with("sqli-f9-") && c.expect == waf_corpus::Expect::Triggers)
        .collect();
    assert!(triggers.len() >= 20, "only {} family-9 Triggers: the check would be vacuous", triggers.len());
    let mut checked = 0;
    for pl in 1..=3u8 {
        let ablated = AblatedOracle::new(pl, &table_a10(), Some(current_collapse)).unwrap();
        let current = PipelineOracle::new(pl);
        for case in triggers.iter().filter(|c| c.min_pl <= pl) {
            let [rule] = case.rules else { panic!("[{}] names one rule", case.id) };
            let field = FieldRef::from(&case.field);
            let a = ablated.eval_field(field);
            assert!(!a.module_rules(MODULE).contains(rule), "[{}] PL{pl}: A10 already fires {rule}: {a:?}", case.id);
            let c = current.eval_field(field);
            assert!(c.module_rules(MODULE).contains(rule), "[{}] PL{pl}: current misses {rule}: {c:?}", case.id);
            checked += 1;
        }
    }
    println!("A10: {checked} case x PL rows, the fixture misses each case's rule and the pipeline fires it");
}

/// A12 (M2 famiglia 10): on every Trigger of the family's corpus block (`sqli-f10-*`: OR /
/// `||` after an identifier, then a constant predicate), the fixture — the two tautology rules
/// as on `main` before the fix — does NOT fire the case's rule, at every PL from the case's
/// `min_pl`, and the current pipeline does. The search-side evidence is
/// `search.rs::a12_or_after_identifier_rediscovered`. Before the fix the second half failed:
/// the current table had no identifier anchor.
#[test]
fn a12_identifier_fixture_misses_family10_cases() {
    let triggers: Vec<_> = cases::all()
        .into_iter()
        .filter(|c| c.id.starts_with("sqli-f10-") && c.expect == waf_corpus::Expect::Triggers)
        .collect();
    assert!(triggers.len() >= 15, "only {} family-10 Triggers: the check would be vacuous", triggers.len());
    let mut checked = 0;
    for pl in 1..=3u8 {
        let ablated = AblatedOracle::new(pl, &table_a12(), Some(current_collapse)).unwrap();
        let current = PipelineOracle::new(pl);
        for case in triggers.iter().filter(|c| c.min_pl <= pl) {
            let [rule] = case.rules else { panic!("[{}] names one rule", case.id) };
            let field = FieldRef::from(&case.field);
            let a = ablated.eval_field(field);
            assert!(!a.module_rules(MODULE).contains(rule), "[{}] PL{pl}: A12 already fires {rule}: {a:?}", case.id);
            let c = current.eval_field(field);
            assert!(c.module_rules(MODULE).contains(rule), "[{}] PL{pl}: current misses {rule}: {c:?}", case.id);
            checked += 1;
        }
    }
    println!("A12: {checked} case x PL rows, the fixture misses each case's rule and the pipeline fires it");
}

/// A11 (M2-P1, a FALSE POSITIVE): on every Clean trap of the fix's corpus block
/// (`sqli-p1-trap-*`: a number then OR / AND and a comparison with a word or a quantity), the
/// fixture — the two tautology rules as on `main` before the fix — DOES fire
/// `sqli-tautology-or` / `-and` at PL1-3 (the OR rule from PL1, the AND rule from PL2), and
/// the current pipeline fires no rule. The other direction, that the fix opens no bypass the
/// fixture blocks, is `search.rs::a11_e2_end_of_token_opens_no_bypass`. Before the fix the
/// second half failed: the current table was the fixture.
#[test]
fn a11_e2_fixture_fires_on_the_p1_traps() {
    let traps: Vec<_> = cases::all()
        .into_iter()
        .filter(|c| c.id.starts_with("sqli-p1-trap-") && c.expect == waf_corpus::Expect::Clean)
        .collect();
    assert!(traps.len() >= 8, "only {} M2-P1 traps: the check would be vacuous", traps.len());
    let mut checked = 0;
    for pl in 1..=3u8 {
        let ablated = AblatedOracle::new(pl, &table_a11(), Some(current_collapse)).unwrap();
        let current = PipelineOracle::new(pl);
        for case in &traps {
            let field = FieldRef::from(&case.field);
            let a = ablated.eval_field(field);
            let fired = a.module_rules(MODULE);
            let and_only = case.id.starts_with("sqli-p1-trap-and-");
            if !and_only || pl >= 2 {
                let rule = if and_only { "sqli-tautology-and" } else { "sqli-tautology-or" };
                assert!(fired.contains(&rule), "[{}] PL{pl}: A11 does not fire {rule}: {a:?}", case.id);
                checked += 1;
            }
            let c = current.eval_field(field);
            assert!(c.rules.is_empty(), "[{}] PL{pl}: the pipeline still fires {:?}", case.id, c.rules);
        }
    }
    println!("A11: {checked} trap x PL rows, the fixture fires the E-2 rule and the pipeline fires nothing");
}

/// A12 (M2-P1 D-7, a FALSE POSITIVE): on every Clean trap of the fix's corpus block
/// (`sqli-d7-trap-*`: an anchor of family 6, then OR / AND and a constant predicate whose
/// closing operand is the first digit of a word or a quantity), the fixture — the two
/// tautology rules as on `main` before the fix — DOES fire `sqli-tautology-or` / `-and` at
/// PL1-3 (the OR rule from PL1, the AND rule from PL2), and the current pipeline fires no rule.
/// The other direction, that the fix opens no bypass the fixture blocks, is
/// `search.rs::a12_constant_predicate_end_of_token_opens_no_bypass`. Before the fix the second
/// half failed: the current table was the fixture.
#[test]
fn a12_fixture_fires_on_the_d7_traps() {
    let traps: Vec<_> = cases::all()
        .into_iter()
        .filter(|c| c.id.starts_with("sqli-d7-trap-") && c.expect == waf_corpus::Expect::Clean)
        .collect();
    assert!(traps.len() >= 8, "only {} D-7 traps: the check would be vacuous", traps.len());
    let mut checked = 0;
    for pl in 1..=3u8 {
        let ablated = AblatedOracle::new(pl, &table_a12(), Some(current_collapse)).unwrap();
        let current = PipelineOracle::new(pl);
        for case in &traps {
            let field = FieldRef::from(&case.field);
            let a = ablated.eval_field(field);
            let fired = a.module_rules(MODULE);
            let and_only = case.id.starts_with("sqli-d7-trap-and-");
            if !and_only || pl >= 2 {
                let rule = if and_only { "sqli-tautology-and" } else { "sqli-tautology-or" };
                assert!(fired.contains(&rule), "[{}] PL{pl}: A12 does not fire {rule}: {a:?}", case.id);
                checked += 1;
            }
            let c = current.eval_field(field);
            assert!(c.rules.is_empty(), "[{}] PL{pl}: the pipeline still fires {:?}", case.id, c.rules);
        }
    }
    println!("A12: {checked} trap x PL rows, the fixture fires the constant-predicate rule and the pipeline fires nothing");
}

/// A3 / A4 are data only in PR-2 (no XSS emulation yet): checked at regex level — the
/// ablated pattern does not match the PR-0 bypass, the current pipeline catches it.
#[test]
fn a3_a4_xss_fixtures_miss_pr0_bypasses() {
    let cases: [(&str, &str, &str); 3] = [
        (A3_XSS_JAVASCRIPT_PROTO, "<a href=\"javascript:alert`1`\">x</a>", "xss-javascript-proto"),
        (A4_XSS_EVENT_HANDLER, "<body onpageshow=alert(1)>", "xss-event-handler"),
        (A4_XSS_EVENT_HANDLER, "<svg><animate onbegin=alert(1) attributeName=x dur=1s>", "xss-event-handler"),
    ];
    for (pattern, payload, rule) in cases {
        let re = regex::Regex::new(pattern).expect("fixture compiles");
        assert!(!re.is_match(payload), "{rule} fixture should miss {payload:?}");
        for pl in 1..=3u8 {
            let current = PipelineOracle::new(pl).eval(&Probe::new(Channel::query("q"), payload));
            assert!(current.module_rules("xss").contains(&rule), "PL{pl}: current misses {rule} on {payload:?}: {current:?}");
        }
    }
}

// ── XSS ablated oracle: fidelity + entity switch ─────────────────────────────────

/// With the CURRENT XSS table and the entity channel on, the emulation fires exactly the
/// `xss` rules the real module fires (contributions filtered by module), on every XSS
/// corpus case × PL1-3. Bite: the derived channel and the headers are part of the scanned
/// surfaces; the `xss-entity-lpar-handler` (x-ref header) and `xss-wire-json-unicode-svg-onload`
/// (derived) cases only fire through them, so dropping either surface makes this fail.
#[test]
fn ablated_xss_oracle_is_faithful_to_real_xss_module() {
    let xss: Vec<_> = cases::all().into_iter().filter(|c| c.module == Module::Xss).collect();
    assert!(!xss.is_empty());
    let table = xss_rules();
    let mut diffs = Vec::new();
    let mut fired = 0;
    for pl in 1..=3u8 {
        let real = PipelineOracle::new(pl);
        let emulated = AblatedOracle::new_xss(pl, &table, true).expect("XSS_RULES compile");
        for case in &xss {
            let field = FieldRef::from(&case.field);
            let (want, got) = (real.eval_field(field), emulated.eval_field(field));
            let (want, got) = (want.module_rules(MODULE_XSS), got.module_rules(MODULE_XSS));
            fired += usize::from(!want.is_empty());
            if want != got {
                let missing: Vec<_> = want.iter().filter(|r| !got.contains(r)).collect();
                let extra: Vec<_> = got.iter().filter(|r| !want.contains(r)).collect();
                diffs.push(format!("[{}] PL{pl}: missing {missing:?}, extra {extra:?}", case.id));
            }
        }
    }
    assert!(fired > 40, "only {fired} real xss firings: the fidelity check would be vacuous");
    assert!(diffs.is_empty(), "ablated xss emulation diverges from the real xss module:\n{}", diffs.join("\n"));
}

/// The entity switch works: a scheme / sink obfuscated with HTML entities
/// (`javas&#99;ript:…`, `confirm&lpar;1&rpar;`) is caught with the entity channel on and
/// missed with it off — the channel X5 is shown to bypass.
#[test]
fn xss_entity_switch_controls_entity_evasion() {
    // Scheme obfuscation (xss-javascript-proto is PL1).
    let scheme = Probe::new(Channel::query("url"), "javas&#99;ript:location=name");
    let on = AblatedOracle::new_xss(1, &xss_rules(), true).unwrap().eval(&scheme);
    let off = AblatedOracle::new_xss(1, &xss_rules(), false).unwrap().eval(&scheme);
    assert!(on.module_rules(MODULE_XSS).contains(&"xss-javascript-proto"), "entity on: {on:?}");
    assert!(off.module_rules(MODULE_XSS).is_empty(), "entity off should miss it: {off:?}");

    // Sink-call obfuscation (xss-js-sink-call is PL2).
    let call = Probe::new(Channel::query("q"), "confirm&lpar;1&rpar;");
    let on = AblatedOracle::new_xss(2, &xss_rules(), true).unwrap().eval(&call);
    let off = AblatedOracle::new_xss(2, &xss_rules(), false).unwrap().eval(&call);
    assert!(on.module_rules(MODULE_XSS).contains(&"xss-js-sink-call"), "entity on: {on:?}");
    assert!(off.module_rules(MODULE_XSS).is_empty(), "entity off should miss it: {off:?}");
}
