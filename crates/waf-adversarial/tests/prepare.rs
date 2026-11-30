// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Seed preparation (PR-4 point 5): raw-channel value extraction, reviewed context
//! overrides and their validation, the run-time divergence fallback, and the effect on
//! the shipped seeds (points recovered, what legitimately stays at zero).

use std::path::PathBuf;

use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::sqli_mutators;
use waf_adversarial::prepare::{extract_value, prepare, ContextSource, ZeroReason};
use waf_adversarial::search::{search_seed, SearchConfig};
use waf_adversarial::seeds::{self, SeedError};
use waf_adversarial::sql_lex::LexContext;
use waf_adversarial::{Channel, Eval, MultipartPart, Oracle, PipelineOracle, Probe};

fn ok(channel: Channel, payload: &str) -> Option<Probe> {
    extract_value(&Probe::new(channel, payload)).expect("extractable")
}

fn refused(channel: Channel, payload: &str) -> &'static str {
    extract_value(&Probe::new(channel, payload)).expect_err("must be refused")
}

#[test]
fn raw_channels_reduce_to_their_single_sql_value() {
    // JSON: single-key objects down to one string leaf, byte-identical re-rendering.
    let p = ok(Channel::JsonRaw, r#"{"id":"1 AND SLEEP(5)"}"#).unwrap();
    assert_eq!((p.channel, p.payload.as_str()), (Channel::Json { path: vec!["id".into()] }, "1 AND SLEEP(5)"));
    let p = ok(Channel::JsonRaw, r#"{"a":{"b":"x' OR \"1\"=\"1\\"}}"#).unwrap();
    assert_eq!(p.channel, Channel::Json { path: vec!["a".into(), "b".into()] });
    assert_eq!(p.payload, "x' OR \"1\"=\"1\\");
    let ct = |c: &str| Channel::RawBody { content_type: c.to_string() };
    assert_eq!(ok(ct("application/json"), r#"{"q":"v"}"#).unwrap().payload, "v");
    // Form / raw query: one pair, decoded once (`+` = space, `%XX`), like the normalizer.
    let p = ok(Channel::FormRaw, "user=admin%27%20OR%20%22abc%22%3D%22abc").unwrap();
    assert_eq!((p.channel, p.payload.as_str()), (Channel::Form { name: "user".into() }, "admin' OR \"abc\"=\"abc"));
    let p = ok(Channel::RawQuery, "x=3%3B+EXEC+%2522a%2522").unwrap();
    assert_eq!((p.channel, p.payload.as_str()), (Channel::Query { name: "x".into() }, "3; EXEC %22a%22"));
    // Cookie: one `name=value`, re-rendered byte for byte by the cookie channel.
    let p = ok(Channel::CookieRaw, "sid=' OR 'ab'<>'ac").unwrap();
    assert_eq!((p.channel, p.payload.as_str()), (Channel::Cookie { name: "sid".into() }, "' OR 'ab'<>'ac"));
    // Multipart: one part with a lone Content-Disposition header (LF or CRLF framing).
    let body = "--B\nContent-Disposition: form-data; name=\"q\"\n\n1' UNION SELECT 1--\n--B--\n";
    let p = ok(ct("multipart/form-data; boundary=B"), body).unwrap();
    let want = Channel::Multipart { field: "q".into(), filename: None, value: String::new(), part: MultipartPart::Value };
    assert_eq!((p.channel, p.payload.as_str()), (want, "1' UNION SELECT 1--"));
    // Channels that already carry the value, and raw bodies whose text IS the value.
    for c in [Channel::query("id"), Channel::Path, Channel::Grpc, Channel::header("x-a"), ct("text/plain")] {
        assert_eq!(ok(c, "1 UNION SELECT 1"), None);
    }
}

#[test]
fn ambiguous_raw_shapes_are_refused_not_approximated() {
    let ct = |c: &str| Channel::RawBody { content_type: c.to_string() };
    assert!(refused(Channel::JsonRaw, r#"{"a":"1","b":"2"}"#).contains("JSON body"));
    assert!(refused(Channel::JsonRaw, r#"{ "id": "1" }"#).contains("JSON body"));
    assert!(refused(Channel::JsonRaw, r#"{"id":1}"#).contains("JSON body"));
    assert!(refused(Channel::JsonRaw, r#"{"id":"\/x"}"#).contains("canonical"), "non-canonical escape");
    assert!(refused(Channel::FormRaw, "a=1&b=2").contains("several"));
    assert!(refused(Channel::CookieRaw, "a=1; b=2").contains("several"));
    assert!(refused(Channel::RawQuery, "a=1&b=2").contains("several"));
    let typed = "--B\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n";
    assert!(refused(ct("multipart/form-data; boundary=B"), typed).contains("multipart"));
    assert!(refused(Channel::Get { path: "/a".into() }, "id=1").contains("path"));
}

/// The search uses an extracted value only if it scores like the raw field; on the
/// shipped seeds it always does, at PL1-3 (so no seed silently falls back). A failure
/// means a corpus case whose extraction is not equivalent: fix `extract_value`.
#[test]
fn extracted_values_score_like_their_raw_fields_on_the_shipped_seeds() {
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let ms = sqli_mutators();
    let mut extracted = 0;
    for pl in 1..=3u8 {
        let oracle = PipelineOracle::new(pl);
        for seed in &set.seeds {
            let prepared = prepare(seed, &set, &ms);
            if !prepared.extracted {
                continue;
            }
            extracted += 1;
            let (raw, value) = (oracle.eval(&prepared.raw), oracle.eval(&prepared.subject.to_probe()));
            let rules = |e: &Eval| {
                let mut r = e.rules.clone();
                r.sort();
                r
            };
            assert_eq!(
                (raw.verdict, raw.score, rules(&raw)),
                (value.verdict, value.score, rules(&value)),
                "{} PL{pl}: extracted {:?} scores differently from the raw field",
                seed.id,
                prepared.subject.to_probe()
            );
        }
    }
    assert!(extracted >= 3 * 10, "only {extracted} extracted seed × PL: vacuous");
}

/// Effect on the shipped seeds: every reviewed context gives points; what stays at zero
/// has an explicit reason, and the only "context not determinable" seeds left are the two
/// documented in `seeds/sqli-corpus-context.toml`.
#[test]
fn shipped_seed_preparation_recovers_points_and_explains_the_rest() {
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let ms = sqli_mutators();
    assert!(set.contexts.len() >= 10, "{} overrides", set.contexts.len());
    let mut zero = Vec::new();
    for seed in &set.seeds {
        let p = prepare(seed, &set, &ms);
        if set.contexts.contains_key(&seed.id) {
            assert_eq!(p.context_source, ContextSource::Override, "{}", seed.id);
            assert!(p.points > 0, "{}: a reviewed context must give points", seed.id);
        }
        match &p.zero {
            None => assert!(p.points > 0),
            Some(reason) => {
                assert_eq!(p.points, 0);
                zero.push((seed.id.clone(), reason.clone()));
            }
        }
    }
    let undeterminable: Vec<&str> =
        zero.iter().filter(|(_, r)| *r == ZeroReason::UnknownContext).map(|(id, _)| id.as_str()).collect();
    assert_eq!(undeterminable, ["sqli-time-nested-sleep-wire", "sqli-taut-str-dquote-form"], "{zero:#?}");
    println!("zero-point seeds ({}): {zero:#?}", zero.len());
}

/// A fake oracle that scores the RAW channel of an extracted seed differently: the search
/// must keep the raw field, unmutated (no evaluation spent), and say why.
struct RawDiffers(PipelineOracle);

impl Oracle for RawDiffers {
    fn eval(&self, p: &Probe) -> Eval {
        let mut e = self.0.eval(p);
        if p.channel == Channel::JsonRaw {
            e.score += 1;
        }
        e
    }
}

#[test]
fn diverging_extraction_falls_back_to_the_raw_field() {
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let seed = set.seeds.iter().find(|s| s.id == "sqli-time-based-json").unwrap();
    let ms = sqli_mutators();
    let prepared = prepare(seed, &set, &ms);
    assert!(prepared.extracted && prepared.points > 0, "{prepared:?}");
    let oracle = RawDiffers(PipelineOracle::new(1));
    let run = search_seed(seed, &prepared, &oracle, 1, &ms, &SearchConfig::new("sqli", 50), 1);
    assert_eq!(run.prepared.zero, Some(ZeroReason::ExtractionDiverges));
    assert_eq!(run.prepared.subject.to_probe(), seed.probe, "the raw field is kept");
    assert_eq!(run.evaluations, 0, "nothing can be mutated");
    assert!(run.blocked_at_origin(), "the origin is the raw field's evaluation: {:?}", run.origin);
}

// ── [[corpus_context]] validation ────────────────────────────────────────────────

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("waf-adversarial-ctx-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn entry(case: &str, context: &str) -> String {
    format!("[[corpus_context]]\ncase = \"{case}\"\nmodule = \"sqli\"\ncontext = \"{context}\"\nreason = \"r\"\n")
}

fn load_err(tag: &str, text: &str) -> String {
    let dir = TempDir::new(tag);
    std::fs::write(dir.0.join("ctx.toml"), text).unwrap();
    match seeds::load(&dir.0, "sqli") {
        Err(e @ (SeedError::Invalid { .. } | SeedError::Parse { .. })) => e.to_string(),
        other => panic!("{tag}: expected an error, got {other:?}"),
    }
}

#[test]
fn context_overrides_are_validated_against_the_corpus() {
    // Accepted: applied by `context_of`, not written into the seed.
    let dir = TempDir::new("ok");
    std::fs::write(dir.0.join("ctx.toml"), entry("sqli-taut-str-multichar", "string-single")).unwrap();
    let set = seeds::load(&dir.0, "sqli").unwrap();
    let seed = set.seeds.iter().find(|s| s.id == "sqli-taut-str-multichar").unwrap();
    assert_eq!(seed.context, "unknown");
    assert_eq!(set.context_of(seed), Some(LexContext::InSingle));

    let cases = [
        ("stale", entry("no-such-case", "numeric"), "no imported corpus"),
        ("unneeded", entry("sqli-union-select-query", "numeric"), "not needed"),
        // `numeric` would pass: the Code reading (literals side by side) IS admitted by the
        // grammar — choosing among admitted readings is the reviewed decision. A context
        // the grammar rules out is refused.
        ("implausible", entry("sqli-taut-str-multichar", "string-double"), "not a possible injection"),
        ("dquote", entry("sqli-taut-str-dquote-form", "string-single"), "not a possible injection"),
        ("no-value", entry("enc-xml-utf16-no-bom", "numeric"), "not needed"),
        (
            "duplicate",
            format!("{}{}", entry("sqli-taut-str-like", "string-single"), entry("sqli-taut-str-like", "string-single")),
            "second",
        ),
        ("bad-context", entry("sqli-taut-str-like", "quoted"), "must be numeric"),
        ("empty-reason", entry("sqli-taut-str-like", "string-single").replace("reason = \"r\"", "reason = \" \""), "`reason` is empty"),
        ("bad-module", entry("sqli-taut-str-like", "string-single").replace("module = \"sqli\"", "module = \"sqlx\""), "unknown `module`"),
        ("unknown-field", entry("sqli-taut-str-like", "string-single") + "note = \"x\"\n", "unknown field"),
    ];
    for (tag, text, want) in cases {
        let err = load_err(tag, &text);
        assert!(err.contains(want), "{tag}: {err}");
    }
}
