// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `Harness` ≡ an INDEPENDENT reference evaluator (F1 plan, PR-1).
//!
//! `run_case_with` / `run_case_fast` delegate to [`Harness`], so comparing the harness
//! against them alone would be nearly tautological: an alteration of `Harness::eval`
//! changes both sides. The reference here is the body of the pre-PR-1 `run_inner`
//! (`main` @ 0f0767f), rewritten with public APIs only and rebuilding everything PER
//! CASE: the corpus pipeline (`corpus_pipeline`), the normalizer, the content prefilter
//! (on the fast path), and the raw context — built here from [`Field`] through the
//! `waf-core` testkit, so it shares neither `build_ctx` nor `FieldRef` with the harness.
//!
//! For every corpus case × PL1-3 × {full, fast} (one `#[test]` per slice), ONE harness
//! reused across the whole corpus must produce the same [`CaseOutcome`] as the reference.
//! Reuse is the point: a harness that kept state between calls, or skipped/forced the
//! prefilter gate, diverges here. The harness evaluates EVERY case, including those the
//! per-case runner skips for `min_pl`, so the reuse sequence is as long as possible.
//!
//! The per-case entry points (`run_case_with` / `run_case_fast`) are also checked against
//! the same reference on the cases they run, which covers the wrapper (`min_pl` skip,
//! `fast` flag, severity forwarding).

use waf_core::testkit::Request;
use waf_core::{Config, RequestContext, SeverityScores};
use waf_corpus::{
    cases, corpus_pipeline, run_case_fast, run_case_with, CaseOutcome, Field, FieldRef, Harness,
    RunResult, Verdict,
};
use waf_detection::ContentPrefilter;
use waf_normalizer::Normalizer;
use waf_pipeline::PipelineVerdict;

/// Deliberately NOT the default weights, so a harness that ignored its `severity`
/// argument would diverge on `score` / `contributions`.
const SEVERITY: SeverityScores = SeverityScores { critical: 7, error: 5, warning: 3, notice: 1 };

// ── Reference evaluator: the pre-PR-1 `run_inner`, everything rebuilt per case ──────

fn reference_eval(field: &Field, pl: u8, severity: SeverityScores, fast: bool) -> CaseOutcome {
    let pipeline = corpus_pipeline(pl, severity);
    let mut ctx = reference_ctx(field);

    // 1. Connection phase (pre-normalization): request smuggling framing checks.
    match pipeline.run_connection(&mut ctx) {
        PipelineVerdict::Reject { rule_id, .. } => {
            return reject_outcome(rule_id, ctx.score, Verdict::Reject);
        }
        PipelineVerdict::Block { rule_id, .. } => {
            return reject_outcome(rule_id, ctx.score, Verdict::Block);
        }
        PipelineVerdict::Allow => {}
    }

    // 2. Normalize. The corpus config keeps the default limits (it only sets mode,
    // threshold, paranoia, severity and enables graphql/grpc).
    let normalizer = Normalizer::new(&Config::default().limits);
    if normalizer.normalize(&mut ctx).is_err() {
        return CaseOutcome {
            triggered: true,
            score: ctx.score,
            matched_rules: vec!["normalization-error".to_string()],
            contributions: Vec::new(),
            verdict: Verdict::Block,
            normalization_failed: true,
            fastpath_skipped: false,
        };
    }

    // 3. Inspection, gated by a prefilter compiled for THIS case only.
    let inspect = !fast || ContentPrefilter::new(pl).is_candidate(&ctx);
    let inspection = pipeline.run_inspection_gated(&mut ctx, inspect);
    let fastpath_skipped = !inspect && matches!(inspection, PipelineVerdict::Allow);

    let mut matched: Vec<String> = ctx
        .score_contributions
        .iter()
        .map(|c| c.rule_id.clone())
        .collect();
    let verdict = match inspection {
        PipelineVerdict::Allow => Verdict::Allow,
        PipelineVerdict::Block { rule_id, .. } => {
            if !matched.contains(&rule_id) {
                matched.push(rule_id);
            }
            Verdict::Block
        }
        PipelineVerdict::Reject { rule_id, .. } => {
            matched.push(rule_id);
            Verdict::Reject
        }
    };

    CaseOutcome {
        triggered: !matched.is_empty() || verdict != Verdict::Allow,
        score: ctx.score,
        matched_rules: matched,
        contributions: ctx.score_contributions.clone(),
        verdict,
        normalization_failed: false,
        fastpath_skipped,
    }
}

fn reject_outcome(rule_id: String, score: u32, verdict: Verdict) -> CaseOutcome {
    CaseOutcome {
        triggered: true,
        score,
        matched_rules: vec![rule_id],
        contributions: Vec::new(),
        verdict,
        normalization_failed: false,
        fastpath_skipped: false,
    }
}

/// The raw (pre-normalization) context for `field`: the pre-PR-1 `build_ctx`, kept
/// verbatim on `Field` so the reference does not share the runner's context builder.
fn reference_ctx(field: &Field) -> RequestContext {
    let req = Request::new();
    match *field {
        Field::Query { name, value } => req.query(name, value).build(),
        Field::RawQuery(qs) => req.raw_query(qs).build(),
        Field::FormBody(raw) => req.method("POST").form_body(raw).build(),
        Field::JsonBody(raw) => req.method("POST").json_body(raw).build(),
        Field::RawBody { content_type, body } => {
            req.method("POST").body(body.as_bytes().to_vec(), content_type).build()
        }
        Field::Post { path, content_type, body } => {
            req.method("POST").path(path).body(body.as_bytes().to_vec(), content_type).build()
        }
        Field::Get { path, query } => req.method("GET").path(path).raw_query(query).build(),
        Field::Grpc { value } => req
            .method("POST")
            .path("/grpc.Svc/Call")
            .body(grpc_frame(&grpc_len_field(1, value.as_bytes())), "application/grpc")
            .build(),
        Field::GrpcNested { depth, leaf } => req
            .method("POST")
            .path("/grpc.Svc/Call")
            .body(grpc_frame(&grpc_nested(depth, leaf)), "application/grpc")
            .build(),
        Field::MultipartFile { field, filename, content } => {
            const BOUNDARY: &str = "----corpusFieldCoverage";
            let disposition = match filename {
                Some(fname) => format!("name=\"{field}\"; filename=\"{fname}\""),
                None => format!("name=\"{field}\""),
            };
            let body = format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; {disposition}\r\n\
                 Content-Type: application/octet-stream\r\n\r\n{content}\r\n--{BOUNDARY}--\r\n"
            );
            req.method("POST")
                .body(body.into_bytes(), &format!("multipart/form-data; boundary={BOUNDARY}"))
                .build()
        }
        Field::RawBytes { content_type, body } => {
            req.method("POST").body(body.to_vec(), content_type).build()
        }
        Field::Cookie(raw) => req.cookie_header(raw).build(),
        Field::Header { name, value } => req.header(name, value).build(),
        Field::Path(path) => req.path(path).build(),
        Field::Smuggling(headers) => {
            let mut req = req.method("POST");
            for (name, value) in headers {
                req = req.header(name, value);
            }
            req.build()
        }
    }
}

fn grpc_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn grpc_len_field(field: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    grpc_varint((field << 3) | 2, &mut out);
    grpc_varint(data.len() as u64, &mut out);
    out.extend_from_slice(data);
    out
}

fn grpc_varint_field(field: u64, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    grpc_varint(field << 3, &mut out);
    grpc_varint(value, &mut out);
    out
}

fn grpc_nested(depth: u32, leaf: &str) -> Vec<u8> {
    let mut inner = grpc_varint_field(2, 300);
    inner.extend_from_slice(&grpc_len_field(15, leaf.as_bytes()));
    for _ in 0..depth {
        let mut wrap = grpc_varint_field(2, 300);
        wrap.extend_from_slice(&grpc_len_field(1, &inner));
        inner = wrap;
    }
    inner
}

fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

// ── Equivalence ──────────────────────────────────────────────────────────────────

/// Every observable field of the outcome.
fn same(a: &CaseOutcome, b: &CaseOutcome) -> bool {
    a.triggered == b.triggered
        && a.score == b.score
        && a.matched_rules == b.matched_rules
        && a.contributions == b.contributions
        && a.verdict == b.verdict
        && a.normalization_failed == b.normalization_failed
        && a.fastpath_skipped == b.fastpath_skipped
}

/// One `(pl, mode)` slice: ONE harness reused across the whole corpus, compared case by
/// case against the reference (and the per-case runner against the reference too).
fn check_equivalence(pl: u8, fast: bool) {
    let mode = if fast { "fast" } else { "full" };
    let all = cases::all();
    assert!(!all.is_empty(), "empty corpus: the equivalence check would be vacuous");

    let harness = Harness::new(pl, SEVERITY);
    let mut mismatches: Vec<String> = Vec::new();
    let (mut compared, mut runner_compared) = (0usize, 0usize);
    for case in &all {
        let want = reference_eval(&case.field, pl, SEVERITY, fast);

        let got = harness.eval(FieldRef::from(&case.field), fast);
        compared += 1;
        if !same(&got, &want) {
            mismatches.push(format!(
                "[{}] PL{pl} {mode} Harness::eval:\n  harness   = {got:?}\n  reference = {want:?}",
                case.id
            ));
        }

        let runner = if fast {
            run_case_fast(case, pl, SEVERITY)
        } else {
            run_case_with(case, pl, SEVERITY)
        };
        if let RunResult::Ran(ran) = runner {
            runner_compared += 1;
            if !same(&ran, &want) {
                mismatches.push(format!(
                    "[{}] PL{pl} {mode} run_case_*:\n  run_case  = {ran:?}\n  reference = {want:?}",
                    case.id
                ));
            }
        }
    }

    assert!(runner_compared > 0, "no case ran at PL{pl}: the runner check would be vacuous");
    assert!(
        mismatches.is_empty(),
        "PL{pl} {mode}: {} divergence(s) from the reference evaluator \
         ({compared} harness evals, {runner_compared} run_case evals):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn pl1_full() {
    check_equivalence(1, false);
}

#[test]
fn pl1_fast() {
    check_equivalence(1, true);
}

#[test]
fn pl2_full() {
    check_equivalence(2, false);
}

#[test]
fn pl2_fast() {
    check_equivalence(2, true);
}

#[test]
fn pl3_full() {
    check_equivalence(3, false);
}

#[test]
fn pl3_fast() {
    check_equivalence(3, true);
}
