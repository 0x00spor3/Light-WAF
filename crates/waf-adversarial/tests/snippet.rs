// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Corpus snippets (F1 plan PR-5a): the snippet generated for a known finding equals a
//! golden committed in `tests/golden/`, and the golden COMPILES and RUNS — it is included
//! below with `include!` — so the generator cannot produce broken code without a test
//! failing. The two known findings are payloads the current WAF already blocks, so the
//! B0 `Case` passes `evaluate` and the B1 regression test passes as it is.
//!
//! The golden files carry the SPDX header (they are `.rs` files of the crate); the
//! comparison strips it and normalizes CRLF (a Windows checkout with `core.autocrlf`).
//! Regenerate with `UPDATE_GOLDEN=1 cargo test -p waf-adversarial --test snippet` after a
//! deliberate generator change, and review the diff.

use waf_adversarial::finding::{channel_type, fingerprint, ChainStep, Finding};
use waf_adversarial::skeleton::{skeleton, SKELETON_VERSION};
use waf_adversarial::snippet::{self, field_source};
use waf_adversarial::sql_lex::LexContext;
use waf_adversarial::{Channel, MultipartPart, Probe};
use waf_corpus::{evaluate, run_case, Case, CaseResult, Expect, Field, Module, BASELINE_PARANOIA};

/// `GOLDEN_B0` IS the golden B0 snippet: it must be a valid `Case` expression.
const GOLDEN_B0: Case = include!("golden/snippet_b0.rs");

/// The golden B1 snippet, compiled as the test function it is (and run with the others).
mod golden_b1 {
    use waf_corpus::{Field, FieldRef, Harness, RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD};
    include!("golden/snippet_b1.rs");
}

const SPDX: &str = "// SPDX-FileCopyrightText: 2026 0x00spor3\n// SPDX-License-Identifier: Apache-2.0\n\n";

fn step(mutator: &str, form: &str, backend: &str) -> ChainStep {
    ChainStep {
        mutator: mutator.to_string(),
        form: form.to_string(),
        rng_state: "0123456789abcdef".repeat(4),
        point: 0,
        of: 1,
        at: 1,
        backend: backend.to_string(),
        semantics: "exact".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn known(
    class: &str,
    pl: u8,
    channel: Channel,
    payload: &str,
    ctx: LexContext,
    seed: &str,
    chain: Vec<ChainStep>,
    score: u32,
    rules: &[&str],
    backend: &str,
) -> Finding {
    let sk = skeleton(payload, ctx);
    let ctype = channel_type(&channel);
    Finding {
        module: "sqli".to_string(),
        pl,
        fingerprint: fingerprint(class, "sqli", &ctype, pl, &sk),
        class: class.to_string(),
        b1_incidental: false,
        out_of_scope: !channel.is_in_scope(),
        prefilter_unsound: false,
        seed_id: seed.to_string(),
        master_seed: 1,
        oracle: "test".to_string(),
        channel_type: ctype,
        channel_name: channel.to_string(),
        channel,
        context: ctx.to_string(),
        seed_payload: String::new(),
        found_payload: payload.to_string(),
        found_chain: Vec::new(),
        found_at_evaluation: 1,
        chain_payload: payload.to_string(),
        chain,
        token_deletions: Vec::new(),
        payload: payload.to_string(),
        score,
        rules: rules.iter().map(|r| r.to_string()).collect(),
        backend: vec![backend.to_string()],
        assumption: backend.to_string(),
        assumptions_seen: vec![backend.to_string()],
        semantics: "exact".to_string(),
        skeleton: sk,
        skeleton_version: SKELETON_VERSION,
        features: Vec::new(),
        witness: false,
        shrink_evaluations: 0,
        interaction: None,
        trigger_setup: None,
    }
}

/// G-1 as minimized on the ablated oracle (the real WAF collapses the comment); with a
/// projection since the semantic features (FIX-9 D-5).
fn known_b0() -> Finding {
    let chain = vec![step("s6-block-comment", "block", "none")];
    let payload = "UNION/**/SELECT username";
    known("B0", 1, Channel::query("id"), payload, LexContext::Code, "sqli-union-select-query", chain, 0, &[], "none")
}

/// An E-2 tautology (`OR 1<2`) moved into a cookie, recorded as a B1 at PL2 on a pre-E-2
/// WAF (synthetic score / rule); the current WAF blocks it (`sqli-tautology-or`).
fn known_b1() -> Finding {
    let chain = vec![step("s10-channel", "cookie", "none")];
    known(
        "B1",
        2,
        Channel::Cookie { name: "id".into() },
        "' OR 1<2-- -",
        LexContext::InSingle,
        "sqli-seed-tautology",
        chain,
        3,
        &["sqli-quote-comment"],
        "none",
    )
}

fn check_golden(name: &str, golden: &str, generated: &str) {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, format!("{SPDX}{generated}")).unwrap();
        return;
    }
    let golden = golden.replace("\r\n", "\n");
    let body = golden.strip_prefix(SPDX).unwrap_or_else(|| panic!("{name}: no SPDX header"));
    assert!(body == generated, "{name} differs from the generator output:\n--- golden\n{body}\n--- generated\n{generated}");
}

#[test]
fn b0_snippet_matches_golden() {
    let generated = snippet::render(&known_b0()).unwrap();
    check_golden("snippet_b0.rs", include_str!("golden/snippet_b0.rs"), &generated);
    assert!(generated.contains("TODO(benign-trap)") && generated.contains("Expect::Clean"));
    assert!(generated.contains("expect: Expect::Triggers"));
}

#[test]
fn b1_snippet_matches_golden() {
    let generated = snippet::render(&known_b1()).unwrap();
    check_golden("snippet_b1.rs", include_str!("golden/snippet_b1.rs"), &generated);
    assert!(generated.contains("TODO(benign-trap)"));
    assert!(generated.contains("outcome.score >= RECOMMENDED_THRESHOLD"));
}

/// The golden `Case` is what the finding describes, and it holds on the current WAF.
#[test]
fn golden_b0_case_is_the_finding_and_triggers() {
    let f = known_b0();
    assert_eq!(GOLDEN_B0.id, format!("sqli-adv-{}", f.fingerprint));
    assert_eq!(GOLDEN_B0.module, Module::Sqli);
    assert_eq!(GOLDEN_B0.expect, Expect::Triggers);
    assert_eq!(GOLDEN_B0.min_pl, 1);
    assert!(matches!(GOLDEN_B0.field, Field::Query { name: "id", value: "UNION/**/SELECT username" }));
    assert_eq!(evaluate(&GOLDEN_B0, &run_case(&GOLDEN_B0, BASELINE_PARANOIA)), CaseResult::Pass);
}

/// The B1 golden test function exists under the expected name (it runs on its own).
#[test]
fn golden_b1_test_function_is_named_after_the_fingerprint() {
    let f = known_b1();
    let src = include_str!("golden/snippet_b1.rs");
    assert!(src.contains(&format!("fn adv_sqli_{}_reaches_threshold()", f.fingerprint)));
}

#[test]
fn out_of_scope_findings_have_no_snippet() {
    let mut f = known_b0();
    f.channel = Channel::user_agent();
    f.out_of_scope = true;
    assert_eq!(snippet::render(&f), None);
}

/// Every channel renders the corpus `Field` the oracle evaluated (the B0 / B1 goldens
/// compile two of these shapes).
#[test]
fn field_source_per_channel() {
    let src = |c: Channel, p: &str| Probe::new(c, p).with_field(field_source);
    assert_eq!(src(Channel::query("id"), "a\"b\n"), r#"Field::Query { name: "id", value: "a\"b\n" }"#);
    assert_eq!(src(Channel::Form { name: "q".into() }, "1 OR 1"), r#"Field::FormBody("q=1%20OR%201")"#);
    assert_eq!(src(Channel::Json { path: vec!["a".into(), "b".into()] }, "x\"y"), r#"Field::JsonBody("{\"a\":{\"b\":\"x\\\"y\"}}")"#);
    assert_eq!(src(Channel::Cookie { name: "id".into() }, "1'"), r#"Field::Cookie("id=1'")"#);
    assert_eq!(src(Channel::header("x-adv"), "1"), r#"Field::Header { name: "x-adv", value: "1" }"#);
    let mp = Channel::Multipart { field: String::new(), filename: None, value: "v".into(), part: MultipartPart::Name };
    assert_eq!(src(mp, "1'"), r#"Field::MultipartFile { field: "1'", filename: None, content: "v" }"#);
    assert_eq!(src(Channel::Path, "/a"), r#"Field::Path("/a")"#);
}
