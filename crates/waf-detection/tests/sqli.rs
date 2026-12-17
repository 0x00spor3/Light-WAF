// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

use waf_core::{
    Bytes, Config, Decision, LimitsConfig, Normalized, ParsedBody,
    RequestContext, Severity, WafMode, WafModule,
};
use waf_normalizer::Normalizer;
use waf_pipeline::{Pipeline, PipelineVerdict};

use waf_detection::sqli::SqliModule;

// ── helpers ───────────────────────────────────────────────────────────────────

fn base_config() -> Config {
    config_with_paranoia(3)
}

fn config_with_paranoia(paranoia_level: u8) -> Config {
    let mut c = Config::default();
    c.waf.paranoia_level = paranoia_level;
    c
}

/// True if the decision is a `Scores` containing a rule with the given id.
fn scores_contains(d: &Decision, rule_id: &str) -> bool {
    matches!(d, Decision::Scores(items) if items.iter().any(|i| i.rule_id == rule_id))
}

/// True for any non-empty `Scores` decision.
fn is_scored(d: &Decision) -> bool {
    matches!(d, Decision::Scores(items) if !items.is_empty())
}

fn base_ctx() -> RequestContext {
    RequestContext {
        client_ip: "127.0.0.1".parse().unwrap(),
        request_id: "t".to_string(),
        timestamp: std::time::SystemTime::now(),
        method: "GET".to_string(),
        path: "/".to_string(),
        raw_path: "/".to_string(),
        query: None,
        http_version: "HTTP/1.1".to_string(),
        headers: vec![],
        cookies: vec![],
        body: Bytes::new(),
        normalized: Normalized::default(),
        score: 0,
        score_contributions: vec![],
    }
}

fn make_sqli() -> SqliModule {
    let mut m = SqliModule::new();
    m.init(&base_config());
    m
}

fn with_query(params: &[(&str, &str)]) -> RequestContext {
    let mut c = base_ctx();
    c.normalized.query_params = params
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    c
}

fn with_form_body(params: &[(&str, &str)]) -> RequestContext {
    let mut c = base_ctx();
    c.normalized.body = ParsedBody::FormUrlEncoded(
        params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    );
    c
}

fn with_json_body(pairs: &[(&str, &str)]) -> RequestContext {
    let mut c = base_ctx();
    c.normalized.body = ParsedBody::JsonFlattened(
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    );
    c
}

fn with_cookies(cookies: &[(&str, &str)]) -> RequestContext {
    let mut c = base_ctx();
    c.normalized.cookies = cookies
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    c
}

// ── detection ─────────────────────────────────────────────────────────────────

#[test]
fn sqli_union_select_detected_in_query() {
    let m = make_sqli();
    let ctx = with_query(&[("id", "1 UNION SELECT username,password FROM users--")]);
    let d = m.inspect(&ctx);
    assert!(scores_contains(&d, "sqli-union-select"), "got: {d:?}");
}

#[test]
fn sqli_or_tautology_detected() {
    let m = make_sqli();
    let ctx = with_query(&[("q", "' OR '1'='1")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_and_tautology_detected() {
    let m = make_sqli();
    let ctx = with_query(&[("id", "1 AND 1=1")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_or_tautology_variants_still_detected() {
    // Recall: the narrowed pattern must still catch every real OR-tautology form.
    let m = make_sqli();
    let payloads = ["or 1=1", "or 'a'='a'", "or x=x", "OR 1 = 1", "or \"a\"=\"a\"", "or 1=1--"];
    for p in payloads {
        assert!(
            scores_contains(&m.inspect(&with_query(&[("q", p)])), "sqli-tautology-or"),
            "missed: {p}"
        );
    }
}

#[test]
fn sqli_and_tautology_still_detected_after_narrowing() {
    let m = make_sqli(); // PL3 → and-tautology (PL2) active
    assert!(scores_contains(
        &m.inspect(&with_query(&[("q", "and 1=1")])),
        "sqli-tautology-and"
    ));
}

#[test]
fn sqli_tautology_no_fp_on_benign_phrases() {
    // Traps: `or word=word` / `and word=word` are legitimate English + query
    // assignments, not tautologies. They blocked at Critical/PL1 before the fix.
    let m = make_sqli();
    let traps = [
        "shoes for men or women=adult",
        "color or size=large",
        "store or online=yes",
        "red and blue=mix",
    ];
    for t in traps {
        let d = m.inspect(&with_query(&[("q", t)]));
        assert!(matches!(d, Decision::Allow), "false positive on {t}: {d:?}");
    }
}

#[test]
fn sqli_tautology_after_identifier_no_fp_on_code() {
    // M2 family 10 takes OR / `||` (AND / `&&`) after an identifier, then a constant
    // predicate. Code with `||` / `&&` cannot be a corpus Clean case (`rce-logical-operator`
    // matches the operator at PL3), so these traps are pinned here, on the SQLi module alone:
    // a default value, a shell fallback, a comparison with `==` / `!==`, a concatenation.
    // A bare TRUE / FALSE after an identifier needs OR and a comment (`|| true` is shell),
    // NOT needs what ends an injected predicate after its number.
    let m = make_sqli();
    let code = [
        "const n = count || 0;",
        "rm -f build.log || true",
        "make && make install || true",
        "this.once = once || false;",
        "if (a || b == 0) {",
        "x || 0 == 0",
        "return a || \"x\" !== y;",
        "first_name || ' ' || last_name",
        "let ok = ready && 0 == pending;",
        "test -f config || exit 1",
        "opts.flag || 'default'",
        "while (running && not_done) {",
    ];
    for p in code {
        let d = m.inspect(&with_query(&[("q", p)]));
        for rule in ["sqli-tautology-or", "sqli-tautology-and"] {
            assert!(!scores_contains(&d, rule), "{rule} fired on code: {p}");
        }
    }
}

// ── E-2: tautology beyond `=`/integers (EXTREME follow-on) ──────────────────────

#[test]
fn sqli_tautology_non_equality_operators_detected() {
    // EXTREME E-2: the tautology matcher was equality/integer-only. Comparison
    // operators and LIKE with numeric operands are equally unequivocal tautologies.
    let m = make_sqli();
    let payloads = [
        "1 OR 1 LIKE 1",
        "1 OR 1<2",
        "1 OR 2>1",
        "1 OR 1<>2",
        "1 OR 1!=2",
        "1 OR 1<=1",
        "1 OR 1>=1",
    ];
    for p in payloads {
        assert!(
            scores_contains(&m.inspect(&with_query(&[("q", p)])), "sqli-tautology-or"),
            "missed E-2 tautology: {p}"
        );
    }
}

#[test]
fn sqli_tautology_float_scientific_hex_operands_detected() {
    // EXTREME E-2: float / scientific-notation / hex operands around `=`.
    let m = make_sqli();
    let payloads = ["1 OR 1.0e1=1e1", "1 OR 0x1=0x1", "1 OR 3.5=3.5"];
    for p in payloads {
        assert!(
            scores_contains(&m.inspect(&with_query(&[("q", p)])), "sqli-tautology-or"),
            "missed E-2 numeric-operand tautology: {p}"
        );
    }
}

#[test]
fn sqli_tautology_e2_no_fp_on_benign_comparisons() {
    // E-2 FP guard: comparison/LIKE operands are restricted to NUMERIC literals, so
    // prose with single-char words around `<`/`>` (`or c>d`) stays clean; only the `=`
    // form keeps the single-char operand (for `'a'='a'`).
    let m = make_sqli();
    let traps = [
        "if a<b or c>d then true",   // single-char words, comparison → numeric-only guards it
        "price < 10 or free shipping",
        "5 or 6 items in stock",
        "compare x or y then z",
    ];
    for t in traps {
        let d = m.inspect(&with_query(&[("q", t)]));
        assert!(matches!(d, Decision::Allow), "E-2 false positive on {t:?}: {d:?}");
    }
}

#[test]
fn sqli_quote_comment_detected() {
    let m = make_sqli();
    let ctx = with_query(&[("name", "admin'--")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_stacked_drop_detected() {
    let m = make_sqli();
    let ctx = with_query(&[("id", "1; DROP TABLE users")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_time_based_sleep_detected() {
    let m = make_sqli();
    let ctx = with_query(&[("id", "1 AND SLEEP(5)")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_detected_in_form_body() {
    let m = make_sqli();
    let ctx = with_form_body(&[("user", "' UNION SELECT 1,2,3--")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_detected_in_json_body() {
    let m = make_sqli();
    let ctx = with_json_body(&[("search", "1 OR 1=1--")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_detected_in_cookie() {
    let m = make_sqli();
    let ctx = with_cookies(&[("session", "' UNION SELECT * FROM sessions--")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_url_decoded_payload_detected() {
    // Simulate normalizer output for q=%27+OR+1%3D1--
    let m = make_sqli();
    let ctx = with_query(&[("q", "' OR 1=1--")]);
    assert!(is_scored(&m.inspect(&ctx)));
}

#[test]
fn sqli_double_encoded_detected_via_normalizer() {
    // %2527 = double-encoded single-quote; after normalizer produces ' OR 1=1--
    let mut c = base_ctx();
    c.query = Some("q=%2527+OR+1%253D1--".to_string());
    Normalizer::new(&LimitsConfig::default()).normalize(&mut c).unwrap();
    assert!(c.normalized.double_encoding_detected, "normalizer should flag double encoding");
    // normalized query param should now be: ' OR 1=1--
    let m = make_sqli();
    assert!(
        is_scored(&m.inspect(&c)),
        "module did not detect sqli in double-decoded value; params: {:?}", c.normalized.query_params
    );
}

#[test]
fn sqli_encoded_payload_in_cookie_detected_via_normalizer() {
    // Regression for the Fase 2 cookie-decode fix: a percent-encoded SQLi payload
    // in a COOKIE (%27%20OR%201%3D1-- → ' OR 1=1--) is now decoded like query/body
    // and detected. Before the fix the raw cookie text would not match.
    let mut c = base_ctx();
    c.headers = vec![("cookie".to_string(), "sid=%27%20OR%201%3D1--".to_string())];
    Normalizer::new(&LimitsConfig::default()).normalize(&mut c).unwrap();
    let m = make_sqli();
    assert!(
        is_scored(&m.inspect(&c)),
        "module did not detect sqli in decoded cookie; cookies: {:?}",
        c.normalized.cookies
    );
}

// ── no false positives ────────────────────────────────────────────────────────

#[test]
fn sqli_no_false_positives_on_legit_input() {
    let m = make_sqli();
    let legit = [
        ("q", "rust programming"),
        ("id", "42"),
        ("name", "Alice"),
        ("filter", "price > 10"),
        ("search", "the best select occasions"),
        ("comment", "Great and helpful product!"),
        ("user", "john.doe@example.com"),
        ("sort", "created_at DESC"),
    ];
    for (k, v) in &legit {
        let ctx = with_query(&[(k, v)]);
        let d = m.inspect(&ctx);
        assert!(
            matches!(d, Decision::Allow),
            "false positive on {k}={v}: {d:?}"
        );
    }
}

// ── pipeline integration ──────────────────────────────────────────────────────

#[test]
fn sqli_allows_in_detection_only_mode() {
    let config = base_config(); // DetectionOnly
    let pipeline = Pipeline::new(&config, vec![Box::new(SqliModule::new())]);
    let mut ctx = with_query(&[("q", "' UNION SELECT 1,2--")]);
    assert!(matches!(pipeline.run(&mut ctx), PipelineVerdict::Allow));
}

#[test]
fn sqli_blocks_in_blocking_mode() {
    let mut config = base_config();
    config.waf.mode = WafMode::Blocking;
    config.waf.block_threshold = 5;
    // union-select is Critical (default = 6, C2 / Fase7-P2, see ARCHITECTURE §7) →
    // reaches the threshold (5) alone.
    let pipeline = Pipeline::new(&config, vec![Box::new(SqliModule::new())]);
    let mut ctx = with_query(&[("q", "' UNION SELECT 1,2--")]);
    assert!(matches!(pipeline.run(&mut ctx), PipelineVerdict::Block { .. }));
}

// ── init behavior ─────────────────────────────────────────────────────────────

#[test]
fn sqli_returns_allow_before_init() {
    // Before init() the module must not panic and must return Allow.
    let m = SqliModule::new();
    let ctx = with_query(&[("q", "' UNION SELECT 1--")]);
    assert!(matches!(m.inspect(&ctx), Decision::Allow));
}

#[test]
fn sqli_detects_after_init() {
    let mut m = SqliModule::new();
    let ctx = with_query(&[("q", "' UNION SELECT 1--")]);
    assert!(matches!(m.inspect(&ctx), Decision::Allow)); // before
    m.init(&base_config());
    assert!(is_scored(&m.inspect(&ctx))); // after
}

#[test]
fn sqli_union_select_emits_critical_severity() {
    let m = make_sqli();
    let ctx = with_query(&[("q", "' UNION SELECT 1--")]);
    match m.inspect(&ctx) {
        Decision::Scores(items) => {
            let it = items.iter().find(|i| i.rule_id == "sqli-union-select").unwrap();
            assert_eq!(it.severity, Severity::Critical);
        }
        other => panic!("expected Scores, got {other:?}"),
    }
}

// ── paranoia level ──────────────────────────────────────────────────────────

#[test]
fn sqli_paranoia_level_gates_low_confidence_rules() {
    // CAST(...) is a Notice rule active only from paranoia level 3.
    let ctx = with_query(&[("id", "CAST(username AS int)")]);

    let mut low = SqliModule::new();
    low.init(&config_with_paranoia(1));
    assert!(
        matches!(low.inspect(&ctx), Decision::Allow),
        "PL1 must not activate the cast-convert rule"
    );

    let mut high = SqliModule::new();
    high.init(&config_with_paranoia(3));
    assert!(
        scores_contains(&high.inspect(&ctx), "sqli-cast-convert"),
        "PL3 must activate the cast-convert rule"
    );
}

// ── G-1: SQL block-comment evasion (`/**/` between keywords) ─────────────────────

#[test]
fn sqli_comment_collapsed_union_select_detected() {
    // The verified real bypass: `/**/` between keywords defeats `union\s+select`.
    let d = make_sqli().inspect(&with_query(&[("q", "x')) UNION/**/SELECT id,email FROM Users--")]));
    assert!(scores_contains(&d, "sqli-union-select"), "got: {d:?}");
}

#[test]
fn sqli_comment_with_content_collapsed_detected() {
    let d = make_sqli().inspect(&with_query(&[("q", "1 UNION/**_**/SELECT 1")]));
    assert!(scores_contains(&d, "sqli-union-select"), "got: {d:?}");
}

#[test]
fn sqli_comment_collapsed_stacked_and_tautology_detected() {
    assert!(
        scores_contains(&make_sqli().inspect(&with_query(&[("q", "1;/**/SELECT 1")])), "sqli-stacked-query"),
        "stacked query via /**/ must be caught"
    );
    assert!(
        scores_contains(&make_sqli().inspect(&with_query(&[("q", "1'/**/OR/**/1=1")])), "sqli-tautology-or"),
        "tautology via /**/ must be caught"
    );
}

#[test]
fn sqli_comment_collapse_in_body_and_cookie() {
    assert!(
        is_scored(&make_sqli().inspect(&with_form_body(&[("q", "a UNION/**/SELECT b")]))),
        "form body /**/ union must be caught"
    );
    let mut c = base_ctx();
    c.normalized.cookies = vec![("sid".to_string(), "1 UNION/**/SELECT 1".to_string())];
    assert!(is_scored(&make_sqli().inspect(&c)), "cookie /**/ union must be caught");
}

/// INVARIANT (reviewer requirement #1): the collapse must NOT erase a match the
/// dedicated versioned-comment rule already provides — it runs on the ORIGINAL value,
/// never only on the collapsed copy (which would strip `/*!…*/` to a bare space).
#[test]
fn sqli_versioned_comment_still_caught_after_collapse() {
    let d = make_sqli().inspect(&with_query(&[("q", "1 /*!50000UNION*/ /*!SELECT*/ 1")]));
    assert!(
        scores_contains(&d, "sqli-mysql-versioned-comment"),
        "versioned /*!…*/ must stay caught (collapse must not eat it): {d:?}"
    );
}

// ── G-1 FP guards: the collapse must not manufacture spurious matches ────────────

#[test]
fn sqli_benign_css_comment_is_clean() {
    // `color:/*red*/blue` → `color: blue` — no SQL keywords.
    let d = make_sqli().inspect(&with_query(&[("style", "color:/*red*/blue;margin:/*x*/0")]));
    assert!(matches!(d, Decision::Allow), "false positive on CSS comment: {d:?}");
}

#[test]
fn sqli_nasty_collapse_adjacency_stays_clean() {
    // Reviewer requirement #3: values where the collapse brings tokens adjacent that,
    // alone, are not suspicious — the `\b`/`_`/`=` boundary gating must hold.
    // `or/**/der`   → `or der`            : tautology needs `<operand>=<operand>`, none here.
    // `information/**/schema` → `information schema` : rule needs the `_` (information_schema).
    // `un/**/ion sel/**/ect`  → `un ion sel ect`     : not the `union`/`select` keywords.
    for v in [
        "or/**/der by name",
        "information/**/schema lookup",
        "un/**/ion sel/**/ect",
        "a/*c*/b and/*c*/text",
    ] {
        let d = make_sqli().inspect(&with_query(&[("q", v)]));
        assert!(matches!(d, Decision::Allow), "false positive on {v:?}: {d:?}");
    }
}

#[test]
fn sqli_unterminated_comment_not_treated_as_separator() {
    // `UNION/*SELECT` (no closing `*/`) comments out the rest → inert SQL, and our
    // collapse leaves it verbatim, so it must NOT synthesise a `UNION SELECT` match.
    let d = make_sqli().inspect(&with_query(&[("q", "1 UNION/*SELECT 1 FROM Users")]));
    assert!(!scores_contains(&d, "sqli-union-select"), "unterminated /* must not match: {d:?}");
}

// ── D-1: error-based / subquery SQLi (DVWA pentest, WAF-DVWA-Report.md) ───────────
// These `… AND <function>(…)` predicates carry no UNION/OR/comment/numeric-tautology
// token, so before this fix they bypassed detection at PL3 (confirmed data exfiltration
// of the admin hash via the XPATH `extractvalue` error channel).

#[test]
fn sqli_error_based_extractvalue_updatexml_detected() {
    let m = make_sqli();
    for p in [
        "1' AND extractvalue(1,concat(0x7e,version()))-- -",
        "1' AND updatexml(1,concat(0x7e,user()),1)-- -",
        "1 and EXTRACTVALUE(1, CONCAT(0x7e, database()))", // case-insensitive + spacing
    ] {
        assert!(
            scores_contains(&m.inspect(&with_query(&[("id", p)])), "sqli-error-based-fn"),
            "missed error-based function SQLi: {p}"
        );
    }
}

#[test]
fn sqli_error_based_exfil_payload_from_dvwa_report_detected() {
    // The exact vector proven to leak `~admin:5f4dcc3b…` through the WAF at PL3.
    let m = make_sqli();
    let p = "1' AND extractvalue(1,concat(0x7e,(SELECT concat(user,0x3a,password) FROM users LIMIT 1)))-- -";
    assert!(
        scores_contains(&m.inspect(&with_query(&[("id", p)])), "sqli-error-based-fn"),
        "the confirmed DVWA exfil payload must now be caught"
    );
}

#[test]
fn sqli_error_exp_overflow_detected() {
    let m = make_sqli();
    for p in ["1' AND exp(~(SELECT * FROM(SELECT version())a))-- -", "1 AND EXP( ~(select 1))"] {
        assert!(
            scores_contains(&m.inspect(&with_query(&[("id", p)])), "sqli-error-exp-overflow"),
            "missed exp() overflow error-based SQLi: {p}"
        );
    }
}

#[test]
fn sqli_subquery_exists_detected() {
    let m = make_sqli();
    for p in ["1' AND EXISTS(SELECT * FROM users)-- -", "1 and exists ( select 1 )"] {
        assert!(
            scores_contains(&m.inspect(&with_query(&[("id", p)])), "sqli-subquery-exists"),
            "missed EXISTS(SELECT …) subquery SQLi: {p}"
        );
    }
}

#[test]
fn sqli_d1_no_false_positives() {
    // Near-zero-FP by construction; these benign values must stay clean.
    let m = make_sqli();
    let traps = [
        ("value", "exp(2)"),                    // math exponential — no `~`
        ("formula", "exp(-1.5) + 3"),           // math — no `~`
        ("doc", "extractValue is a helper method"), // prose — no `(` attached
        ("note", "update xml sitemap nightly"), // words with space, not `updatexml(`
        ("q", "check if the file exists (the record)"), // `exists (` but no `select`
    ];
    for (k, v) in traps {
        let d = m.inspect(&with_query(&[(k, v)]));
        assert!(matches!(d, Decision::Allow), "D-1 false positive on {k}={v:?}: {d:?}");
    }
}

/// FIX-CANON R1: the line-comment collapse ends a comment at a real line break or at the
/// multipart fallback's framing marker U+FFFE, not at U+FFFD. An invalid byte inside a comment
/// is part of the comment for every database, so `1 UNION#x` + U+FFFD + `SELECT 1` is the
/// statement `1 UNION`: it matched only through the collapse, a false positive (corpus Clean
/// `sqli-canon-r1-fffd-inside-comment`).
#[test]
fn sqli_canon_r1_line_comment_ends_at_the_marker_not_at_fffd() {
    let m = make_sqli();
    let d = m.inspect(&with_query(&[("id", "1 UNION#x\u{FFFE}SELECT 1")]));
    assert!(scores_contains(&d, "sqli-union-select"), "marker not a line end: {d:?}");
    let d = m.inspect(&with_query(&[("id", "1 UNION#x\u{FFFD}SELECT 1")]));
    assert!(!scores_contains(&d, "sqli-union-select"), "U+FFFD read as a line end: {d:?}");
}
