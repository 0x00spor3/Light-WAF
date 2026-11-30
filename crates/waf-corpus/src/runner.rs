// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The case runner: build a fresh raw context, run the real pipeline exactly as
//! the proxy does, and report what fired.
//!
//! Flow (mirrors `waf-proxy`): `run_connection` (pre-normalization framing /
//! smuggling) → `Normalizer::normalize` → `run_inspection` (content modules).
//!
//! Pipeline configuration, fixed for the corpus:
//! - **Blocking mode** so a Connection-phase `Reject` (request smuggling → 400) is
//!   observable as a verdict;
//! - **block_threshold = u32::MAX** so the anomaly threshold never short-circuits
//!   inspection — every matched rule is recorded and the full cumulative score is
//!   available to Pilastro 2;
//! - **rate limiter omitted** (neutralized) so a shared `client_ip` across
//!   sequential cases never produces a spurious 429;
//! - **all detection modules enabled** at the requested paranoia level.

use std::sync::OnceLock;

use waf_core::testkit::Request;
use waf_core::{
    Config, GraphqlConfig, GrpcConfig, RequestContext, ScoreContribution, SeverityScores, WafMode, WafModule,
};
use waf_detection::ContentPrefilter;
use waf_detection::evasion::EvasionModule;
use waf_detection::graphql::GraphqlModule;
use waf_detection::grpc::GrpcModule;
use waf_detection::header_injection::HeaderInjectionModule;
use waf_detection::ldap::LdapModule;
use waf_detection::lfi_rfi::LfiRfiModule;
use waf_detection::mail::MailModule;
use waf_detection::nosql::NosqlModule;
use waf_detection::path_traversal::PathTraversalModule;
use waf_detection::rce::RceModule;
use waf_detection::request_smuggling::RequestSmugglingModule;
use waf_detection::scanner::ScannerModule;
use waf_detection::sqli::SqliModule;
use waf_detection::ssi::SsiModule;
use waf_detection::ssrf::SsrfModule;
use waf_detection::ssti::SstiModule;
use waf_detection::xss::XssModule;
use waf_detection::xxe::XxeModule;
use waf_normalizer::Normalizer;
use waf_pipeline::{Pipeline, PipelineVerdict};

use crate::{Case, Field};

/// Worst-case paranoia: the highest level any shipped rule declares, so every rule
/// is active. Conservative baseline for the anti-regression guard.
pub const BASELINE_PARANOIA: u8 = waf_detection::HIGHEST_RULE_PARANOIA;

/// Simplified verdict mirror (decoupled from `PipelineVerdict`'s payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
    Reject,
}

/// Outcome of attempting to run a case at a given execution paranoia level.
#[derive(Debug, Clone)]
pub enum RunResult {
    /// `execution_pl < case.min_pl`: the targeted rule is not active, so the case
    /// is not counted (neither recall nor false positive).
    Skipped,
    /// The case ran through the pipeline.
    Ran(CaseOutcome),
}

/// What a single case produced when run through the pipeline.
#[derive(Debug, Clone)]
pub struct CaseOutcome {
    /// At least one rule fired (content match, smuggling reject, or parser limit).
    pub triggered: bool,
    /// Cumulative anomaly score (feeds Pilastro 2). Zero for smuggling/parser-limit
    /// rejections, which do not accumulate score.
    pub score: u32,
    /// rule_ids that fired, in order (diagnostic + "at least one of" assertions).
    pub matched_rules: Vec<String>,
    /// Per-match score breakdown (`module` / `rule_id` / `severity` / `points`)
    /// under the run's `severity_scores`. Lets Pilastro 2 compute the **own-merit**
    /// score (sum of points whose `module` == case.module) separately from the
    /// total (overlaps included). Empty for smuggling/parser-limit rejections.
    pub contributions: Vec<ScoreContribution>,
    /// Final verdict observed.
    pub verdict: Verdict,
    /// True when normalization itself failed (a defensive-limit / parser rejection,
    /// equivalent to a 400). Counts as a trigger.
    pub normalization_failed: bool,
    /// True when the Pilastro 3 fast-path bypassed CONTENT inspection AND the outcome
    /// was a clean Allow (the prefilter proved no content rule could match). False on
    /// the full path, and false when a STRUCTURAL module (e.g. graphql) still acted on
    /// the skip path — that is a decision, not an avoided-work skip.
    pub fastpath_skipped: bool,
}

/// Run one case at the given execution paranoia level under the **default** (CRS)
/// severity weights. Returns [`RunResult::Skipped`] when `execution_pl <
/// case.min_pl`. Used by Pilastro 1 (detection recall, threshold = MAX).
pub fn run_case(case: &Case, execution_pl: u8) -> RunResult {
    run_case_with(case, execution_pl, SeverityScores::default())
}

/// Run one case under arbitrary `severity_scores` — Pilastro 2's seam for tuning.
/// The run keeps `block_threshold = u32::MAX` so the full cumulative score is
/// captured uncut; blocking against a candidate threshold is computed offline from
/// `score` / `contributions`. Each run builds a **fresh** context and pipeline —
/// no state crosses cases.
pub fn run_case_with(case: &Case, execution_pl: u8, severity: SeverityScores) -> RunResult {
    run_inner(case, execution_pl, severity, false)
}

/// Pilastro 3: same as [`run_case_with`] but with the content **fast-path** active.
/// After normalization the [`ContentPrefilter`] is consulted; when it proves no
/// content rule can match, inspection is skipped and the outcome is Allow with
/// `fastpath_skipped = true`. Otherwise it delegates to the identical full path.
pub fn run_case_fast(case: &Case, execution_pl: u8, severity: SeverityScores) -> RunResult {
    run_inner(case, execution_pl, severity, true)
}

/// Thin wrapper over [`Harness`]: one fresh harness per case, so the per-case entry
/// points keep their "nothing crosses cases" contract while sharing the ONE evaluation
/// code path with long-lived harness users (the adversarial fuzzer).
fn run_inner(case: &Case, execution_pl: u8, severity: SeverityScores, fast: bool) -> RunResult {
    if execution_pl < case.min_pl {
        return RunResult::Skipped;
    }
    RunResult::Ran(Harness::new(execution_pl, severity).eval(FieldRef::from(&case.field), fast))
}

// ── Harness (reusable evaluator) ──────────────────────────────────────────────────

/// A corpus evaluator built **once** per `(paranoia, severity)`: the fixed corpus
/// [`Config`], the [`Pipeline`] (all modules initialised, every `RegexSet` compiled),
/// the [`Normalizer`] and the [`ContentPrefilter`]. [`Harness::eval`] then runs any
/// number of payloads without rebuilding anything — the seam for callers that evaluate
/// far more inputs than the static corpus (the F1 adversarial fuzzer).
///
/// The prefilter is compiled lazily, on the first fast-path `eval`: it is a large
/// `RegexSet` union that the full path never consults, and `run_case_with` (the bulk of
/// `validation.rs`) builds a fresh harness per case, so an eager build would make every
/// full-path case pay for it. It depends only on the paranoia level, never on a request.
///
/// `run_case*` are wrappers over a fresh `Harness`, so there is a single evaluation
/// code path. Every `eval` builds a fresh [`RequestContext`]; the harness itself holds
/// no per-request state (only `&self` is needed), so it is shareable across threads.
pub struct Harness {
    config: Config,
    pipeline: Pipeline,
    normalizer: Normalizer,
    prefilter: OnceLock<ContentPrefilter>,
}

/// What [`Harness::prepare`] produced: a context ready for content inspection, or the
/// final outcome of a request that never reaches it (the same outcome
/// [`Harness::eval`] / `run_case*` report for it).
///
/// `Ready` is by far the common variant and the value is moved once, then consumed:
/// boxing the context would add one allocation to every evaluation for no gain.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Prepared {
    /// Connection phase allowed and normalization succeeded: `ctx.normalized` is filled.
    Ready(RequestContext),
    /// The connection phase did not Allow (request smuggling framing): Reject (≈400),
    /// or Block in a pipeline configured to block there.
    Rejected(CaseOutcome),
    /// Normalization failed: a defensive-limit / parser rejection (≈400), reported as
    /// Block with rule `normalization-error` and `normalization_failed = true`.
    NormalizationFailed(CaseOutcome),
}

// `std::thread::scope` workers share one harness by reference (F1 plan §2.6).
const _: () = {
    fn assert<T: Send + Sync>() {}
    let _ = assert::<Harness>;
};

impl Harness {
    /// Build the corpus pipeline and normalizer at `execution_pl` under `severity`
    /// (same parameters as [`run_case_with`]). The prefilter follows on first fast use.
    pub fn new(execution_pl: u8, severity: SeverityScores) -> Self {
        let config = corpus_config(execution_pl, severity);
        let pipeline = build_pipeline(&config);
        let normalizer = Normalizer::new(&config.limits);
        Self { config, pipeline, normalizer, prefilter: OnceLock::new() }
    }

    /// The fixed corpus config this harness was built from.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The content prefilter at this harness's paranoia level (compiled on first use).
    fn prefilter(&self) -> &ContentPrefilter {
        self.prefilter.get_or_init(|| ContentPrefilter::new(self.config.waf.paranoia_level))
    }

    /// Build the raw context for `field` and take it through the pre-inspection phases
    /// with this harness's pipeline and normalizer: the connection phase (request
    /// smuggling framing), then normalization. [`Harness::eval`] starts from here, so
    /// there is one code path for context construction; callers that inspect the
    /// normalized context themselves (benches, the F1 ablated oracle) use it directly.
    pub fn prepare(&self, field: FieldRef<'_>) -> Prepared {
        let mut ctx = build_ctx(field);

        // 1. Connection phase (pre-normalization): request smuggling framing checks.
        match self.pipeline.run_connection(&mut ctx) {
            PipelineVerdict::Reject { rule_id, .. } => {
                return Prepared::Rejected(reject_outcome(rule_id, ctx.score, Verdict::Reject));
            }
            PipelineVerdict::Block { rule_id, .. } => {
                return Prepared::Rejected(reject_outcome(rule_id, ctx.score, Verdict::Block));
            }
            PipelineVerdict::Allow => {}
        }

        // 2. Normalize. A failure here is a defensive-limit / parser rejection (≈400).
        if self.normalizer.normalize(&mut ctx).is_err() {
            return Prepared::NormalizationFailed(CaseOutcome {
                triggered: true,
                score: ctx.score,
                matched_rules: vec!["normalization-error".to_string()],
                contributions: Vec::new(),
                verdict: Verdict::Block,
                normalization_failed: true,
                fastpath_skipped: false,
            });
        }
        Prepared::Ready(ctx)
    }

    /// Evaluate one injection point. `fast = false` is the full path of
    /// [`run_case_with`]; `fast = true` consults the prefilter as [`run_case_fast`]
    /// does. Unlike `run_case*` there is no `min_pl` skip: the caller picked the PL.
    pub fn eval(&self, field: FieldRef<'_>, fast: bool) -> CaseOutcome {
        let mut ctx = match self.prepare(field) {
            Prepared::Ready(ctx) => ctx,
            Prepared::Rejected(outcome) | Prepared::NormalizationFailed(outcome) => return outcome,
        };

        // 3. Inspection phase, through the SAME gate the proxy uses (Pilastro 3): when
        // `fast`, the prefilter decides whether to inspect; `run_inspection_gated` is the
        // single shared gating point, so the oracle tests the production code path.
        let inspect = !fast || self.prefilter().is_candidate(&ctx);
        let inspection = self.pipeline.run_inspection_gated(&mut ctx, inspect);
        // A genuine fast-path skip = CONTENT inspection was bypassed AND the outcome was a
        // clean Allow. When inspection is skipped a STRUCTURAL module (e.g. graphql) still
        // runs and may Block/Reject — that is NOT a skip (no work was avoided, a decision
        // was made), so the security fail-safe (a skip must never hide a block) still holds.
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

/// Borrowed mirror of [`Field`], one variant per variant with `&'a` payloads instead of
/// `&'static` ones, so payloads built at runtime (a fuzzer's mutants) can be evaluated
/// through the same context builder as the static corpus. See [`Field`] for what each
/// variant means; `From<&Field>` converts a corpus case's field losslessly.
#[derive(Debug, Clone, Copy)]
pub enum FieldRef<'a> {
    Query { name: &'a str, value: &'a str },
    RawQuery(&'a str),
    FormBody(&'a str),
    JsonBody(&'a str),
    RawBody { content_type: &'a str, body: &'a str },
    Post { path: &'a str, content_type: &'a str, body: &'a str },
    Get { path: &'a str, query: &'a str },
    Grpc { value: &'a str },
    GrpcNested { depth: u32, leaf: &'a str },
    MultipartFile {
        field: &'a str,
        filename: Option<&'a str>,
        content: &'a str,
    },
    RawBytes { content_type: &'a str, body: &'a [u8] },
    Cookie(&'a str),
    Header { name: &'a str, value: &'a str },
    Path(&'a str),
    Smuggling(&'a [(&'a str, &'a str)]),
}

impl<'a> From<&'a Field> for FieldRef<'a> {
    fn from(field: &'a Field) -> Self {
        match *field {
            Field::Query { name, value } => FieldRef::Query { name, value },
            Field::RawQuery(qs) => FieldRef::RawQuery(qs),
            Field::FormBody(raw) => FieldRef::FormBody(raw),
            Field::JsonBody(raw) => FieldRef::JsonBody(raw),
            Field::RawBody { content_type, body } => FieldRef::RawBody { content_type, body },
            Field::Post { path, content_type, body } => FieldRef::Post { path, content_type, body },
            Field::Get { path, query } => FieldRef::Get { path, query },
            Field::Grpc { value } => FieldRef::Grpc { value },
            Field::GrpcNested { depth, leaf } => FieldRef::GrpcNested { depth, leaf },
            Field::MultipartFile { field, filename, content } => {
                FieldRef::MultipartFile { field, filename, content }
            }
            Field::RawBytes { content_type, body } => FieldRef::RawBytes { content_type, body },
            Field::Cookie(raw) => FieldRef::Cookie(raw),
            Field::Header { name, value } => FieldRef::Header { name, value },
            Field::Path(path) => FieldRef::Path(path),
            Field::Smuggling(headers) => FieldRef::Smuggling(headers),
        }
    }
}

/// Build the raw (pre-normalization) context from the case's injection point.
fn build_ctx(field: FieldRef<'_>) -> RequestContext {
    let req = Request::new();
    match field {
        FieldRef::Query { name, value } => req.query(name, value).build(),
        FieldRef::RawQuery(qs) => req.raw_query(qs).build(),
        FieldRef::FormBody(raw) => req.method("POST").form_body(raw).build(),
        FieldRef::JsonBody(raw) => req.method("POST").json_body(raw).build(),
        FieldRef::RawBody { content_type, body } => {
            req.method("POST").body(body.as_bytes().to_vec(), content_type).build()
        }
        FieldRef::Post { path, content_type, body } => {
            req.method("POST").path(path).body(body.as_bytes().to_vec(), content_type).build()
        }
        FieldRef::Get { path, query } => req.method("GET").path(path).raw_query(query).build(),
        FieldRef::Grpc { value } => req
            .method("POST")
            .path("/grpc.Svc/Call")
            .body(grpc_frame(&grpc_len_field(1, value.as_bytes())), "application/grpc")
            .build(),
        FieldRef::GrpcNested { depth, leaf } => req
            .method("POST")
            .path("/grpc.Svc/Call")
            .body(grpc_frame(&grpc_nested(depth, leaf)), "application/grpc")
            .build(),
        FieldRef::MultipartFile { field, filename, content } => {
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
        FieldRef::RawBytes { content_type, body } => {
            req.method("POST").body(body.to_vec(), content_type).build()
        }
        FieldRef::Cookie(raw) => req.cookie_header(raw).build(),
        FieldRef::Header { name, value } => req.header(name, value).build(),
        FieldRef::Path(path) => req.path(path).build(),
        FieldRef::Smuggling(headers) => {
            let mut req = req.method("POST");
            for (name, value) in headers {
                req = req.header(name, value);
            }
            req.build()
        }
    }
}

// ── gRPC body encoders (for `Field::Grpc*`) ─────────────────────────────────────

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

/// A length-delimited (wire-type 2) protobuf field carrying `data`.
fn grpc_len_field(field: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    grpc_varint((field << 3) | 2, &mut out);
    grpc_varint(data.len() as u64, &mut out);
    out.extend_from_slice(data);
    out
}

/// A varint (wire-type 0) field — used to force NON-UTF-8 bytes so a wrapping sub-message
/// is recursed (not mistaken for a string leaf).
fn grpc_varint_field(field: u64, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    grpc_varint(field << 3, &mut out);
    grpc_varint(value, &mut out);
    out
}

/// `depth` nested sub-messages (each wraps a varint → non-UTF-8 → recursion) with a
/// benign `leaf` string at the bottom.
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

/// Wrap a protobuf message in one uncompressed gRPC frame `[0][len:4 BE][msg]`.
fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// All detection modules except the rate limiter (neutralized). Mirrors the
/// proxy's `build_modules` ordering: smuggling first (Connection), then content.
fn build_pipeline(config: &Config) -> Pipeline {
    let modules: Vec<Box<dyn WafModule>> = vec![
        Box::new(RequestSmugglingModule::new()),
        Box::new(SqliModule::new()),
        Box::new(XssModule::new()),
        Box::new(PathTraversalModule::new()),
        Box::new(RceModule::new()),
        Box::new(LfiRfiModule::new()),
        Box::new(SsrfModule::new()),
        Box::new(LdapModule::new()),
        Box::new(NosqlModule::new()),
        Box::new(MailModule::new()),
        Box::new(SstiModule::new()),
        Box::new(ScannerModule::new()),
        Box::new(SsiModule::new()),
        Box::new(XxeModule::new()),
        Box::new(HeaderInjectionModule::new()),
        Box::new(EvasionModule::new()),
        Box::new(GraphqlModule::new()),
        Box::new(GrpcModule::new()),
    ];
    Pipeline::new(config, modules)
}

// ── bench seams (Pilastro 3) ───────────────────────────────────────────────────

/// A corpus pipeline at `(pl, severity)` — public so `examples/fastpath_bench.rs`
/// can build it once and time inspection in isolation.
pub fn corpus_pipeline(pl: u8, severity: SeverityScores) -> Pipeline {
    build_pipeline(&corpus_config(pl, severity))
}

/// Build + run the connection phase + normalize a context for `field` (no content
/// inspection). Returns `None` when the connection phase already rejects (request
/// smuggling) or normalization fails — those cases have no inspection to benchmark.
/// Public for benches. One-shot wrapper over a fresh [`Harness`] and
/// [`Harness::prepare`]; to prepare many fields, keep a `Harness` and call `prepare`.
pub fn prepared_ctx(field: &Field, pl: u8, severity: SeverityScores) -> Option<RequestContext> {
    match Harness::new(pl, severity).prepare(FieldRef::from(field)) {
        Prepared::Ready(ctx) => Some(ctx),
        Prepared::Rejected(_) | Prepared::NormalizationFailed(_) => None,
    }
}

/// Fixed corpus pipeline config (see module docs for the rationale). `severity` is
/// the only scoring knob the caller varies; the threshold stays at MAX so the run
/// captures the full uncut score regardless of the candidate threshold.
fn corpus_config(paranoia: u8, severity: SeverityScores) -> Config {
    let mut c = Config::default();
    c.waf.mode = WafMode::Blocking;
    // Never let the anomaly threshold short-circuit inspection: we want every matched
    // rule + the full cumulative score for every case.
    c.waf.block_threshold = u32::MAX;
    c.waf.paranoia_level = paranoia;
    c.waf.severity_scores = severity;
    // All modules enabled. GraphQL and gRPC are OFF in production by default (opt-in),
    // so the corpus harness turns them ON (graphql with introspection-blocking) to
    // exercise the structural cases; default caps apply.
    c.modules.graphql = GraphqlConfig { enabled: true, block_introspection: true, ..Default::default() };
    c.modules.grpc = GrpcConfig { enabled: true, ..Default::default() };
    c
}


