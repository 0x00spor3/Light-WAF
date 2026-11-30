// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `PipelineOracle` ≡ the corpus `Harness` at C2 through the `Probe` → `FieldRef` path,
//! and the `PREFILTER_UNSOUND` check.
//!
//! The reference is `Harness::eval` called DIRECTLY on a `FieldRef` built here (one
//! harness per PL, reused across all cases, C2 weights taken from `waf_corpus`). Harness ≡
//! per-case runner is covered by `waf-corpus/tests/harness_equivalence.rs`; this file
//! pins what the oracle adds on top: the probe's channel conversion and the C2 scoring.

use waf_adversarial::oracle::{prefilter_violations, THRESHOLD};
use waf_adversarial::{Channel, Decision, Eval, MultipartPart, Oracle, PipelineOracle, PrefilterViolation, Probe};
use waf_corpus::{
    cases, CaseOutcome, Field, FieldRef, Harness, Module, Verdict, RECOMMENDED_SEVERITY,
    RECOMMENDED_THRESHOLD,
};

fn sqli_cases() -> Vec<waf_corpus::Case> {
    let all: Vec<_> = cases::all().into_iter().filter(|c| c.module == Module::Sqli).collect();
    assert!(!all.is_empty(), "no SQLi case in the corpus");
    all
}

/// Decision at `t` of a `threshold = MAX` outcome — local copy of `decide` in
/// `waf-corpus/tests/validation.rs`, independent of the oracle's own.
fn decision(o: &CaseOutcome, t: u32) -> Decision {
    match o.verdict {
        Verdict::Reject => Decision::Reject,
        Verdict::Block => Decision::Block,
        Verdict::Allow if o.score >= t => Decision::Block,
        Verdict::Allow => Decision::Allow,
    }
}

/// `None` when the oracle's `Eval` carries exactly the harness' full / fast outcomes.
fn diff(e: &Eval, full: &CaseOutcome, fast: &CaseOutcome) -> Option<String> {
    let t = RECOMMENDED_THRESHOLD;
    let same = e.score == full.score
        && e.rules == full.matched_rules
        && e.contributions == full.contributions
        && e.normalization_failed == full.normalization_failed
        && e.verdict == decision(full, t)
        && e.fast_verdict == decision(fast, t)
        && e.fastpath_skipped == fast.fastpath_skipped;
    (!same).then(|| format!("\n  oracle  = {e:?}\n  harness = {full:?}\n  fast    = {fast:?}"))
}

/// Every SQLi corpus case × PL1-3, through `eval_field` AND through the `Probe` built
/// from the case (`from_corpus_field`, original channel kept) — every case, whatever its
/// `min_pl`, since the reference harness has no skip either.
#[test]
fn pipeline_oracle_matches_harness_on_sqli_corpus() {
    let mut mismatches = Vec::new();
    let mut compared = 0;
    for pl in 1..=3u8 {
        let harness = Harness::new(pl, RECOMMENDED_SEVERITY);
        let oracle = PipelineOracle::new(pl);
        for case in sqli_cases() {
            let field = FieldRef::from(&case.field);
            let (full, fast) = (harness.eval(field, false), harness.eval(field, true));
            compared += 1;
            if let Some(d) = diff(&oracle.eval_field(field), &full, &fast) {
                mismatches.push(format!("[{}] PL{pl} eval_field:{d}", case.id));
            }
            if let Ok(probe) = Probe::from_corpus_field(&case.field) {
                if let Some(d) = diff(&oracle.eval(&probe), &full, &fast) {
                    mismatches.push(format!("[{}] PL{pl} probe {}:{d}", case.id, probe.channel));
                }
            }
        }
    }
    assert!(compared > 0);
    assert!(mismatches.is_empty(), "{} divergence(s) over {compared} cases:\n{}", mismatches.len(), mismatches.join("\n"));
}

/// `application/x-www-form-urlencoded` the WHATWG way (`*-._` and alphanumerics verbatim,
/// space as `+`, the rest `%XX`): deliberately NOT the oracle's encoder, but decoding to
/// the same value.
fn whatwg_form_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b' ' => out.push('+'),
            b'*' | b'-' | b'.' | b'_' => out.push(b as char),
            b if b.is_ascii_alphanumeric() => out.push(b as char),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The wrapping channels (the corpus import never produces them): every SQLi `Query`
/// payload is re-injected through each of them, and the probe must evaluate exactly like
/// the harness on a field built HERE independently (`serde_json` for the JSON nesting,
/// a different form encoder, the literal multipart / cookie layout).
#[test]
fn wrapping_channels_match_harness_on_sqli_payloads() {
    let payloads: Vec<&str> = sqli_cases()
        .iter()
        .filter_map(|c| match c.field {
            Field::Query { value, .. } => Some(value),
            _ => None,
        })
        .collect();
    assert!(payloads.len() > 50, "only {} SQLi query payloads", payloads.len());

    let mut mismatches = Vec::new();
    let mut compared = 0;
    for pl in 1..=3u8 {
        let harness = Harness::new(pl, RECOMMENDED_SEVERITY);
        let oracle = PipelineOracle::new(pl);
        for &p in &payloads {
            let form = format!("q={}", whatwg_form_encode(p));
            let json_nested = serde_json::json!({ "a": { "b": p } }).to_string();
            let json_top = serde_json::to_string(p).unwrap();
            let cookie = format!("sid={p}");
            let mp = |field, filename, part| Channel::Multipart {
                field: String::from(field),
                filename,
                value: "v".to_string(),
                part,
            };
            let cases: Vec<(Channel, FieldRef<'_>)> = vec![
                (Channel::Form { name: "q".into() }, FieldRef::FormBody(&form)),
                (Channel::Json { path: vec!["a".into(), "b".into()] }, FieldRef::JsonBody(&json_nested)),
                (Channel::Json { path: vec![] }, FieldRef::JsonBody(&json_top)),
                (Channel::Cookie { name: "sid".into() }, FieldRef::Cookie(&cookie)),
                (
                    mp("f", None, MultipartPart::Value),
                    FieldRef::MultipartFile { field: "f", filename: None, content: p },
                ),
                (
                    mp("f", Some("a.txt".into()), MultipartPart::Filename),
                    FieldRef::MultipartFile { field: "f", filename: Some(p), content: "v" },
                ),
                (
                    mp("f", None, MultipartPart::Name),
                    FieldRef::MultipartFile { field: p, filename: None, content: "v" },
                ),
            ];
            for (channel, field) in cases {
                let (full, fast) = (harness.eval(field, false), harness.eval(field, true));
                compared += 1;
                if let Some(d) = diff(&oracle.eval(&Probe::new(channel.clone(), p)), &full, &fast) {
                    mismatches.push(format!("[{p:?}] PL{pl} {channel}:{d}"));
                }
            }
        }
    }
    assert!(mismatches.is_empty(), "{} divergence(s) over {compared} evaluations:\n{}", mismatches.len(), mismatches.join("\n"));
}

// ── PREFILTER_UNSOUND: the pure check on hand-built outcomes ────────────────────

fn outcome(score: u32, rules: &[&str], verdict: Verdict, skipped: bool) -> CaseOutcome {
    CaseOutcome {
        triggered: !rules.is_empty() || verdict != Verdict::Allow,
        score,
        matched_rules: rules.iter().map(|r| r.to_string()).collect(),
        contributions: Vec::new(),
        verdict,
        normalization_failed: false,
        fastpath_skipped: skipped,
    }
}

/// What a fast path that skips EVERYTHING would return for any request.
fn skip_everything() -> CaseOutcome {
    outcome(0, &[], Verdict::Allow, true)
}

#[test]
fn prefilter_check_on_hand_built_outcomes() {
    let t = THRESHOLD;
    let blocked = outcome(6, &["sqli-union-select"], Verdict::Allow, false);
    let sub_threshold = outcome(3, &["xss-js-sink-call"], Verdict::Allow, false);
    let clean = outcome(0, &[], Verdict::Allow, false);

    // Equal paths, or a sound skip of a clean request: nothing to report.
    assert!(prefilter_violations(&blocked, &blocked, t).is_empty());
    assert!(prefilter_violations(&clean, &skip_everything(), t).is_empty());

    // Skipping a request the full path blocks: the critical DEC 3 case.
    assert_eq!(
        prefilter_violations(&blocked, &skip_everything(), t),
        vec![
            PrefilterViolation::DecisionMismatch { full: Decision::Block, fast: Decision::Allow },
            PrefilterViolation::SkipHidesBlock { full: Decision::Block },
            PrefilterViolation::SkipDespiteMatch { rules: vec!["sqli-union-select".into()] },
        ]
    );
    // Same decision (Allow) but rules fired: soundness still violated.
    assert_eq!(
        prefilter_violations(&sub_threshold, &skip_everything(), t),
        vec![PrefilterViolation::SkipDespiteMatch { rules: vec!["xss-js-sink-call".into()] }]
    );
    // A pipeline Reject (smuggling) hidden by a skip.
    let rejected = outcome(0, &["smuggling-cl-te"], Verdict::Reject, false);
    assert!(prefilter_violations(&rejected, &skip_everything(), t)
        .contains(&PrefilterViolation::SkipHidesBlock { full: Decision::Reject }));
    // Inspection ran on both paths but they drift.
    let drift = outcome(3, &["xss-js-sink-call"], Verdict::Allow, false);
    assert_eq!(
        prefilter_violations(&blocked, &drift, t),
        vec![
            PrefilterViolation::DecisionMismatch { full: Decision::Block, fast: Decision::Allow },
            PrefilterViolation::ScoreDrift { full: 6, fast: 3 },
            PrefilterViolation::RulesDrift {
                full: vec!["sqli-union-select".into()],
                fast: vec!["xss-js-sink-call".into()],
            },
        ]
    );
    // The decision at T is derived offline from the uncut score.
    assert_eq!(waf_adversarial::oracle::decide(&outcome(t, &["r"], Verdict::Allow, false), t), Decision::Block);
    assert_eq!(waf_adversarial::oracle::decide(&outcome(t - 1, &["r"], Verdict::Allow, false), t), Decision::Allow);
}

/// A fake fast path that skips everything, composed through the SAME `Eval` constructor
/// `PipelineOracle` uses: it must be flagged on every SQLi `Triggers` case.
#[test]
fn skip_everything_prefilter_is_flagged_on_sqli_triggers() {
    for pl in 1..=3u8 {
        let harness = Harness::new(pl, RECOMMENDED_SEVERITY);
        let mut flagged = 0;
        for case in sqli_cases() {
            if case.expect != waf_corpus::Expect::Triggers || case.min_pl > pl {
                continue;
            }
            let full = harness.eval(FieldRef::from(&case.field), false);
            assert!(!full.matched_rules.is_empty(), "[{}] PL{pl}: Triggers case fired nothing", case.id);
            let e = Eval::from_outcomes(full, &skip_everything(), THRESHOLD);
            assert!(e.prefilter_unsound(), "[{}] PL{pl}: a skip-everything fast path was NOT flagged", case.id);
            flagged += 1;
        }
        assert!(flagged > 0, "PL{pl}: no SQLi Triggers case ran");
    }
}

/// The real prefilter never trips the check on the real corpus (every case, PL1-3).
#[test]
fn real_prefilter_is_sound_on_whole_corpus() {
    let mut unsound = Vec::new();
    for pl in 1..=3u8 {
        let oracle = PipelineOracle::new(pl);
        for case in cases::all() {
            let e = oracle.eval_field(FieldRef::from(&case.field));
            if e.prefilter_unsound() {
                unsound.push(format!("[{}] PL{pl}: {:?}", case.id, e.prefilter));
            }
        }
    }
    assert!(unsound.is_empty(), "PREFILTER_UNSOUND on the real corpus:\n{}", unsound.join("\n"));
}
