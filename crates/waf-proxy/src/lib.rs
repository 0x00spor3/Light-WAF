// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

mod accept;
mod body_budget;
pub mod config;
mod inspection;
pub mod metrics;
mod nofile;
mod read_cap;
pub mod tls;

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{watch, Notify};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[doc(hidden)]
pub use crate::accept::AcceptGate;
use crate::body_budget::{BodyBudget, Charge, Pace, Refusal, Stall};
use crate::metrics::{Metrics, Outcome};
use crate::read_cap::ReadCap;
#[doc(hidden)]
pub use nofile::raise_nofile_limit;
use tls::TlsCertSource;
use tracing::{debug, error, info, warn};

use waf_core::{
    ClientIpResolver, Config, FailMode, InspectionConfig, IpSource, Normalized, RateLimitState,
    RequestContext, ResilienceConfig, StateStore, WafMode, WafModule,
};
use waf_detection::{
    crs::CrsModule,
    evasion::EvasionModule,
    graphql::GraphqlModule, grpc::GrpcModule, header_injection::HeaderInjectionModule, ldap::LdapModule,
    lfi_rfi::LfiRfiModule,
    mail::MailModule, nosql::NosqlModule, path_traversal::PathTraversalModule,
    rate_limit::RateLimitModule,
    rce::RceModule, request_smuggling::RequestSmugglingModule, scanner::ScannerModule,
    sqli::SqliModule, ssi::SsiModule, ssrf::SsrfModule, ssti::SstiModule, xss::XssModule,
    xxe::XxeModule, ContentPrefilter,
};
use waf_normalizer::Normalizer;
use waf_pipeline::{NoopLogger, Pipeline, PipelineVerdict};
use waf_wasm::{WasmModule, WasmOptions};

pub type HyperBoxBody = BoxBody<Bytes, hyper::Error>;

/// A factory that (re)builds the injected detection modules. Called ONCE at bind and again
/// on every config reload — so modules injected by an embedder (BOUNDARY §4) SURVIVE a
/// SIGHUP and are re-`init`'d, instead of being dropped (the pre-0.3 behaviour). It returns
/// a `Result` as a UNIT: on error the whole reload is aborted and the last-good `Reloadable`
/// (which still holds the working modules) is kept — the modules are never dropped on a
/// failed rebuild. A boxed closure so an embedder can capture its own (enterprise) config.
pub type ModuleFactory =
    dyn Fn() -> Result<Vec<Box<dyn WafModule>>, Box<dyn std::error::Error + Send + Sync>>
        + Send
        + Sync;

/// How long the connections in flight may take to finish when the listening socket has become
/// unusable. Nobody asked for that shutdown, so nobody bounds it: without a limit one silent
/// connection would keep alive a process that accepts no more. The same time Kubernetes gives by
/// default (`terminationGracePeriodSeconds`).
const LISTENER_FAILURE_DRAIN: Duration = Duration::from_secs(30);

/// Headers that must not be forwarded verbatim to the backend (RFC 7230).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "host", // re-set by hyper from the target URI
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// What makes this process's request ids its own. The counter starts at 0 in every process, so alone
/// it repeats on every node and after every restart, and the control plane would mix up two requests.
/// Not a secret: it only has to differ.
static REQUEST_ID_PREFIX: LazyLock<u64> = LazyLock::new(|| {
    let mut bytes = [0u8; 8];
    #[allow(deprecated)] // rustls 0.23.48: ring has no post-quantum kx; tracked in #137
    let random = tokio_rustls::rustls::crypto::ring::default_provider().secure_random;
    match random.fill(&mut bytes) {
        Ok(()) => u64::from_ne_bytes(bytes),
        // No system randomness: the standard library's per-process hash keys are the next best thing.
        Err(_) => {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u32(std::process::id());
            h.finish()
        }
    }
});

/// `req-<process>-<counter>`, both in hex. Readers must treat it as opaque.
fn next_request_id() -> String {
    let n = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("req-{:016x}-{n:x}", *REQUEST_ID_PREFIX)
}

pub fn full_body(data: impl Into<Bytes>) -> HyperBoxBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

/// A buffered body that emits one DATA frame, then one TRAILERS frame. A plain `Full`
/// cannot carry trailers; gRPC puts its status in HTTP/2 trailers (`grpc-status`/
/// `grpc-message`), so relaying them requires this. Used only when trailers are present —
/// the non-gRPC path keeps using `full_body` (byte-identical to before).
struct FramedBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Body for FramedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }
}

/// Box a buffered body, attaching `trailers` when present. With no trailers this is exactly
/// `full_body` (so the non-gRPC datapath is unchanged); with trailers it is a `FramedBody`.
fn body_with_trailers(data: Bytes, trailers: Option<HeaderMap>) -> HyperBoxBody {
    match trailers {
        None => full_body(data),
        Some(t) => FramedBody { data: Some(data), trailers: Some(t) }
            .map_err(|never| match never {})
            .boxed(),
    }
}

/// Collect a body into `(bytes, trailers)` — the trailer-preserving alternative to
/// `collect().to_bytes()`. Keeps the buffered model (so the body is still inspectable)
/// while not discarding the trailers that follow it (Step-0 invariant).
async fn collect_with_trailers<B>(body: B) -> Result<(Bytes, Option<HeaderMap>), B::Error>
where
    B: Body<Data = Bytes>,
{
    let collected = body.collect().await?;
    let trailers = collected.trailers().cloned();
    Ok((collected.to_bytes(), trailers))
}

/// A request body read under a size limit, the body budget and its pace.
enum ReadBody<B> {
    /// The whole body, at most `limit` bytes, and its trailers.
    Complete(Bytes, Option<HeaderMap>),
    /// More than `limit` bytes. The chunks read so far (at most `limit` plus one frame) and the
    /// unread rest: nothing past the limit is buffered.
    TooLarge(Vec<Bytes>, B),
    /// No room in the budget or the client's share (`body_budget.rs`): the chunks read so far
    /// and the unread rest.
    Refused(Vec<Bytes>, B, Refusal),
    /// Under the minimum rate, or idle for too long: the chunks read so far and the unread rest.
    Stalled(Vec<Bytes>, B, Stall),
}

/// Read a request body, stopping as soon as it exceeds `limit` bytes. Collecting it whole
/// first let one request make the proxy buffer as much as the client sent, whatever
/// `max_body_size` said. A declared length over the limit stops before reading anything.
///
/// `charge` takes the bytes received so far plus `frame_credit` before each read (capped by what
/// is left of the body), and the bytes of each frame once it has it, waiting for room in the
/// budget if need be. For h1 the credit is the largest chunk one read can hand over
/// (`read_cap::READ_CAP`), so a request that waits for room holds nothing it has not paid for;
/// for h2 it is 0, as its frames are in memory already (`body_budget.rs`). `pace` bounds how long
/// the next frame may take; time spent waiting for the budget is the proxy's, not the client's,
/// and moves both clocks forward. While the body is read it is in the budget's register of
/// holders, and is cut (`Stall::Pressure`) if picked as the slowest one while another request
/// waits for room; once read whole it has left the register and is never cut.
async fn read_body<B>(
    body: B,
    limit: usize,
    frame_credit: usize,
    charge: &mut Charge,
    pace: &Pace,
) -> Result<ReadBody<B>, B::Error>
where
    B: Body<Data = Bytes> + Unpin,
{
    if body.size_hint().lower() > limit as u64 {
        return Ok(ReadBody::TooLarge(Vec::new(), body));
    }
    // A request without a body (GET, an h2 HEADERS frame that ends the stream) is not charged
    // and has no clock.
    if body.is_end_stream() {
        return Ok(ReadBody::Complete(Bytes::new(), None));
    }
    let start = tokio::time::Instant::now();
    let holder = charge.watch(pace, start.into_std());
    let read = read_frames(body, limit, frame_credit, charge, pace, start, holder.as_deref()).await;
    charge.unwatch(matches!(read, Ok(ReadBody::Stalled(_, _, Stall::Pressure))));
    read
}

/// The loop of `read_body`, from `start`; `holder`: its entry in the register of holders.
async fn read_frames<B>(
    mut body: B,
    limit: usize,
    frame_credit: usize,
    charge: &mut Charge,
    pace: &Pace,
    mut start: tokio::time::Instant,
    holder: Option<&body_budget::Holder>,
) -> Result<ReadBody<B>, B::Error>
where
    B: Body<Data = Bytes> + Unpin,
{
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut len = 0usize;
    let mut trailers: Option<HeaderMap> = None;
    let mut last = start;
    let cap = limit.saturating_add(1);
    let picked = || holder.is_some_and(body_budget::Holder::is_cut);
    loop {
        // What is left of a declared length, when hyper knows it.
        let left = body.size_hint().upper().map_or(usize::MAX, |u| usize::try_from(u).unwrap_or(usize::MAX));
        let credit = frame_credit.min(cap.saturating_sub(len)).min(left);
        match charge.ensure(len + credit).await {
            Ok(waited) => {
                start += waited;
                last += waited;
                if let (Some(h), false) = (holder, waited.is_zero()) {
                    h.progress(start.into_std(), len);
                }
            }
            Err(_) if picked() => return Ok(ReadBody::Stalled(chunks, body, Stall::Pressure)),
            Err(refusal) => return Ok(ReadBody::Refused(chunks, body, refusal)),
        }
        let deadline = pace.deadline(start.into_std(), last.into_std(), len);
        let next = {
            let frame = async {
                match deadline {
                    Some((at, stall)) => tokio::time::timeout_at(at.into(), body.frame()).await.map_err(|_| stall),
                    None => Ok(body.frame().await),
                }
            };
            match holder {
                // A frame that is there wins: the end of a body read whole is never cut.
                Some(h) => tokio::select! {
                    biased;
                    next = frame => next,
                    () = h.picked() => Err(Stall::Pressure),
                },
                None => frame.await,
            }
        };
        let next = match next {
            Ok(next) => next,
            Err(stall) => return Ok(ReadBody::Stalled(chunks, body, stall)),
        };
        let Some(frame) = next else { break };
        match frame?.into_data() {
            Ok(data) => {
                len += data.len();
                last = tokio::time::Instant::now();
                // Pay for the frame before keeping it: an h2 frame (no credit), or more than the
                // credit (not expected for h1, whose reads are capped at the credit).
                match charge.ensure(len.min(cap)).await {
                    Ok(waited) => {
                        start += waited;
                        last += waited;
                    }
                    Err(refusal) => {
                        chunks.push(data);
                        let refused = if picked() { ReadBody::Stalled(chunks, body, Stall::Pressure) } else { ReadBody::Refused(chunks, body, refusal) };
                        return Ok(refused);
                    }
                }
                if let Some(h) = holder {
                    h.progress(start.into_std(), len);
                }
                chunks.push(data);
                if len > limit {
                    return Ok(ReadBody::TooLarge(chunks, body));
                }
            }
            Err(frame) => {
                if let Ok(t) = frame.into_trailers() {
                    // Several trailer frames are merged, as `Collected` does.
                    match trailers.as_mut() {
                        Some(all) => all.extend(t),
                        None => trailers = Some(t),
                    }
                }
            }
        }
    }
    let bytes = match chunks.len() {
        0 => Bytes::new(),
        1 => chunks.pop().unwrap_or_default(),
        _ => {
            let mut all = Vec::with_capacity(len);
            for chunk in &chunks {
                all.extend_from_slice(chunk);
            }
            Bytes::from(all)
        }
    };
    Ok(ReadBody::Complete(bytes, trailers))
}

/// A body forwarded uninspected without being buffered: the chunks already read, then the rest
/// as it arrives, trailers included. For a body over `max_body_size` under `on_parser_limit =
/// "fail_open"`, and in detection-only for a body refused by the budget or too slow. It keeps
/// the request's budget charge until the backend has taken the chunks it carries, then lets it
/// go: the rest passes through unbuffered, and a body cut under pressure must free its room.
struct PrefixedBody<B> {
    prefix: std::collections::VecDeque<Bytes>,
    rest: B,
    charge: Option<Charge>,
}

impl<B> Body for PrefixedBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        if let Some(data) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        // The backend asks for more than the chunks read: they are handed over.
        self.charge = None;
        Pin::new(&mut self.rest).poll_frame(cx)
    }
}

/// The body handed to `forward_to_backend`.
enum ForwardBody {
    /// Read whole (and inspected, on the inspecting path), with its trailers.
    Buffered(Bytes, Option<HeaderMap>),
    /// Streamed through as it arrives: an oversized body under `on_parser_limit = "fail_open"`.
    Streamed(HyperBoxBody),
}

/// A gRPC request, by Content-Type (`application/grpc`, `+proto`, `-web`, …). Such requests
/// are forwarded over h2c with their trailers relayed; everything else takes the unchanged
/// h1 path.
fn is_grpc_request(parts: &hyper::http::request::Parts) -> bool {
    parts
        .headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.trim_start().starts_with("application/grpc"))
        .unwrap_or(false)
}

fn parse_cookies(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, value)| {
            value.split(';').filter_map(|pair| {
                let mut parts = pair.splitn(2, '=');
                let key = parts.next()?.trim().to_string();
                let val = parts.next().unwrap_or("").trim().to_string();
                Some((key, val))
            })
        })
        .collect()
}

fn build_context(
    parts: &hyper::http::request::Parts,
    body: &Bytes,
    client_addr: SocketAddr,
    ip_resolver: &ClientIpResolver,
) -> RequestContext {
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().map(str::to_string);
    let method = parts.method.to_string();
    let http_version = format!("{:?}", parts.version);

    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value.to_str().ok().map(|v| (name.to_string(), v.to_string()))
        })
        .collect();

    let cookies = parse_cookies(&headers);

    let normalized = Normalized::default();

    // Resolve the real client IP ONCE here: rate limiting, logging and future
    // Geo/IP-reputation all read it back from `ctx.client_ip` (single source of
    // truth). A fallback behind a trusted proxy means a spoofing attempt or a
    // misconfigured upstream — log it.
    let request_id = next_request_id();
    let resolved = ip_resolver.resolve(client_addr.ip(), &headers);
    match resolved.source {
        IpSource::FallbackMissingHeader | IpSource::FallbackMalformed => warn!(
            request_id = %request_id,
            peer = %client_addr.ip(),
            source = ?resolved.source,
            "client-IP resolution fell back to peer address"
        ),
        IpSource::DirectPeer | IpSource::TrustedHeader => {}
    }

    RequestContext {
        client_ip: resolved.ip,
        request_id,
        timestamp: SystemTime::now(),
        method,
        path: path.clone(),
        raw_path: path,
        query,
        http_version,
        headers,
        cookies,
        body: body.clone(),
        normalized,
        score: 0,
        score_contributions: vec![],
    }
}

/// Config-derived state, rebuilt as a unit on every hot reload and swapped
/// atomically. A request loads either the entire old or the entire new value —
/// never a mix of recompiled rules and stale thresholds.
struct Reloadable {
    backend: String,
    /// `limits.max_body_size`: the request body is read up to this many bytes, no further.
    max_body_size: usize,
    normalizer: Normalizer,
    pipeline: Pipeline,
    /// Fast-path skip prefilter (Fase 7 / Pillar 3). Built here, in the SAME unit as
    /// `pipeline`, from the same rule sources and the same `paranoia_level` snapshot,
    /// so a reload regenerates both together — they can never drift apart.
    prefilter: ContentPrefilter,
    ip_resolver: ClientIpResolver,
    resilience: ResilienceConfig,
    /// `waf.mode`: what a full inspection lane does (503 when blocking, uninspected otherwise).
    mode: WafMode,
    /// Thresholds, wait and queue bound of the inspection lanes. Their thread counts are
    /// process lifetime (`StaticState::lanes`).
    inspection: InspectionConfig,
    /// The per-request side of the body budget and the connection timeouts of `[limits]`. The
    /// budget's size and the h2 stream limit are process lifetime (`StaticState`).
    body: BodyLimits,
}

/// What `[limits]` says about one request's body and one connection, as of the last reload.
struct BodyLimits {
    pace: Pace,
    /// `body_budget_wait_ms`.
    wait: std::time::Duration,
    /// `body_budget_per_client_bytes`; 0 = no per-client share.
    per_client: usize,
    /// `header_read_timeout_ms`; `None` = no limit.
    header_read_timeout: Option<std::time::Duration>,
}

impl BodyLimits {
    fn from_config(l: &waf_core::LimitsConfig) -> Self {
        Self {
            pace: Pace::from_limits(l),
            wait: std::time::Duration::from_millis(l.body_budget_wait_ms),
            per_client: l.body_budget_per_client_bytes,
            header_read_timeout: (l.header_read_timeout_ms > 0)
                .then(|| std::time::Duration::from_millis(l.header_read_timeout_ms)),
        }
    }
}

/// Process-lifetime state that survives reloads:
/// - `client`: the hyper connection pool (kept warm);
/// - `listen_addr`: the bound address (restart-required if it changes);
/// - `rl_state`: the rate-limiter token buckets (NOT reset by a reload, so a
///   reload cannot be used to clear an attacker's throttle);
/// - `current`: the atomically-swappable `Reloadable`.
struct StaticState {
    client: Client<HttpConnector, HyperBoxBody>,
    /// A SEPARATE h2c (HTTP/2 prior-knowledge) client used ONLY for gRPC targets. Kept
    /// distinct from `client` on purpose: flipping the general client to `http2_only` would
    /// break all existing h1 forwarding — gRPC needs end-to-end h2, the rest stays h1.
    grpc_client: Client<HttpConnector, HyperBoxBody>,
    listen_addr: SocketAddr,
    rl_state: RateLimitState,
    current: RwLock<Arc<Reloadable>>,
    mode: HandlerMode,
    /// Inbound TLS terminator (Phase 12). `Some` ⇒ the listener serves ONLY TLS (h1/h2
    /// by ALPN); `None` ⇒ cleartext (h1 + h2c). Built once at bind; a required-but-broken
    /// cert fails the bind, so there is no runtime path that downgrades to cleartext.
    tls_acceptor: Option<TlsAcceptor>,
    /// Process-lifetime metrics (B1). Survives reloads like the rate-limit store. Recorded
    /// once per request in `handle`; served by the metrics task (`Proxy::metrics_listener`).
    metrics: Arc<Metrics>,
    /// Factory that rebuilds the injected (embedder) modules on every reload (core 0.3). Process
    /// lifetime, so `Reloader::reload_from` can re-run it in place of the pre-0.3 `Vec::new()` —
    /// this is what makes `.add_module`-style injected modules survive a SIGHUP. `None` ⇒ no
    /// injected modules to carry across a reload (the default OPEN build).
    module_factory: Option<Arc<ModuleFactory>>,
    /// The inspection lanes (`inspection.rs`). Process lifetime: their threads are fixed at bind,
    /// a reload changes only thresholds, wait and queue bound.
    lanes: inspection::Lanes,
    /// The request-body budget (`body_budget.rs`), sized at bind.
    body_budget: Arc<BodyBudget>,
    /// `limits.body_budget_bytes` as configured at bind, to warn when a reload changes it.
    body_budget_configured: Option<usize>,
    /// `limits.h2_max_concurrent_streams`, fixed at bind.
    h2_max_streams: u32,
}

/// Which request handler the accept loop dispatches to. `Inspect` is the ONLY mode a
/// configured WAF ever uses (every public `bind*` sets it). `Passthrough` is a
/// `#[doc(hidden)]` bench seam set ONLY by `bind_passthrough` — no `config.toml` field
/// reaches it (that is the line separating a bench seam from a production bypass flag).
/// It exists so the Fase 9 (c) load-test can measure the WAF-overhead delta against the
/// SAME `forward_to_backend` the inspecting path uses.
#[derive(Clone, Copy)]
enum HandlerMode {
    Inspect,
    Passthrough,
}

impl StaticState {
    /// Load the current config snapshot: take the read lock just long enough to
    /// clone the `Arc`, then release it (never held across `.await`). Poisoning is
    /// recovered (`into_inner`) because the only writer holds the lock solely for a
    /// pointer assignment that cannot panic — so the data is never left invalid.
    fn current(&self) -> Arc<Reloadable> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// Handle that can hot-reload a running proxy's configuration. Obtained via
/// `Proxy::reloader()`; cheap to clone (an `Arc`). Used by the SIGHUP task in the
/// binary and directly by tests.
#[derive(Clone)]
pub struct Reloader(Arc<StaticState>);

impl Reloader {
    /// Re-read, validate (reusing Pillar-1 `config::load`) and atomically swap.
    /// On any error the current configuration is KEPT and the error is logged —
    /// a failed reload never degrades a working WAF.
    pub fn reload_from(&self, path: &Path) -> Result<(), config::LoadError> {
        let new_cfg = match config::load(path) {
            Ok(c) => c,
            Err(e) => {
                error!(error = %e, "config reload failed; keeping current configuration");
                return Err(e);
            }
        };

        // Restart-required: the inspection threads are fixed at bind.
        let cpus = available_cpus();
        let (medium, large) = (new_cfg.inspection.medium_threads(cpus), new_cfg.inspection.large_threads(cpus));
        let current = (self.0.lanes.threads(inspection::Lane::Medium), self.0.lanes.threads(inspection::Lane::Large));
        if (medium, large) != current {
            warn!(
                current_medium = current.0,
                current_large = current.1,
                requested_medium = medium,
                requested_large = large,
                "inspection thread counts change requires a restart; keeping the current lanes"
            );
        }

        // The body budget is sized at bind: a reload cannot make one body larger than it. Such a
        // body would wait for room it can never get, then be refused (503) every time, until a
        // restart (AUDIT-MEM D3). Refused like any invalid configuration, so the working one is
        // kept and the operator sees why, rather than applied with a warning and a silent outage.
        let budget = self.0.body_budget.bytes();
        let max_body_size = new_cfg.limits.max_body_size;
        if budget > 0 && budget <= max_body_size {
            let e = config::LoadError::InvalidLimits {
                path: path.to_path_buf(),
                reason: format!(
                    "limits.max_body_size ({max_body_size}) must be below the request-body budget fixed at startup ({budget} bytes); restart to resize the budget"
                ),
            };
            error!(error = %e, "config reload failed; keeping current configuration");
            return Err(e);
        }
        warn_if_few_whole_bodies(budget, max_body_size);

        // Restart-required: the body budget is sized at bind, the h2 settings are per listener.
        if new_cfg.limits.body_budget_bytes != self.0.body_budget_configured {
            warn!(
                current = ?self.0.body_budget_configured,
                requested = ?new_cfg.limits.body_budget_bytes,
                "limits.body_budget_bytes change requires a restart; keeping the current budget"
            );
        }
        if new_cfg.limits.h2_max_concurrent_streams != self.0.h2_max_streams {
            warn!(
                current = self.0.h2_max_streams,
                requested = new_cfg.limits.h2_max_concurrent_streams,
                "limits.h2_max_concurrent_streams change requires a restart; keeping the current value"
            );
        }

        // Restart-required field: the socket is already bound.
        if new_cfg.proxy.listen != self.0.listen_addr {
            warn!(
                current = %self.0.listen_addr,
                requested = %new_cfg.proxy.listen,
                "proxy.listen change requires a restart; keeping the current bind address"
            );
        }

        // Rebuild the injected (embedder) modules via the factory (core 0.3). Pre-0.3 this
        // passed `Vec::new()`, silently dropping every `.add_module` module on a reload. The
        // factory is fallible as a UNIT: if it errors (e.g. an enterprise schema file became
        // invalid on disk), the whole reload is ABORTED and the current `Reloadable` — which
        // still holds the working modules — is kept, exactly like a rejected config. No
        // partial rebuild, no unprotected window, and the modules are never dropped on error.
        let extra = match &self.0.module_factory {
            Some(factory) => match factory() {
                Ok(modules) => modules,
                Err(e) => {
                    error!(error = %e, "module factory failed on reload; keeping current configuration");
                    return Err(config::LoadError::ModuleFactory(e.to_string()));
                }
            },
            None => Vec::new(),
        };

        // Rebuild ALL config-derived state (rules recompiled, CIDR re-parsed),
        // reusing the shared rate-limit buckets so the throttle state survives.
        let new_reloadable = build_reloadable(&new_cfg, self.0.rl_state.clone(), extra);

        // Atomic swap. The write section is a single pointer assignment that
        // cannot panic, so the lock is never poisoned by this path; recover
        // defensively anyway so a foreign poison can't wedge reloads.
        *self
            .0
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(new_reloadable);
        info!("configuration reloaded");
        Ok(())
    }
}

/// Build an upstream-error response per `on_upstream_error`: 502 (fail_closed,
/// definitive gateway failure) or 503 (fail_open, retryable). Note: "fail_open"
/// here does NOT pass traffic through — there is no origin to reach — it only
/// softens the status to a retryable one. Always logged (critical operational event).
fn upstream_error_response(
    ctx: &RequestContext,
    resilience: &ResilienceConfig,
    detail: &str,
) -> Response<HyperBoxBody> {
    let (status, body) = match resilience.on_upstream_error {
        FailMode::FailClosed => (502, "Bad Gateway"),
        FailMode::FailOpen => (503, "Service Unavailable"),
    };
    warn!(
        request_id = %ctx.request_id,
        client_ip = %ctx.client_ip,
        status = status,
        policy = ?resilience.on_upstream_error,
        detail = detail,
        "upstream error: applying on_upstream_error policy"
    );
    Response::builder().status(status).body(full_body(body)).unwrap()
}

/// Serialize the per-rule score breakdown to a compact JSON array for the decision-log
/// (`score_contributions` field). This is the data the enterprise control-plane drill-down
/// (§7) reconstructs a blocked verdict from — emitted only on the already-logged denied path,
/// never per benign request. Serialization of this plain data cannot realistically fail; an
/// empty array on the theoretical error keeps the log line well-formed.
fn contributions_json(ctx: &RequestContext) -> String {
    serde_json::to_string(&ctx.score_contributions).unwrap_or_else(|_| "[]".to_string())
}

/// Map a denying pipeline verdict to an HTTP response (403 for Block, the
/// carried status — e.g. 429 + `Retry-After` — for Reject). `Allow` → `None`.
fn deny_response(
    ctx: &RequestContext,
    verdict: PipelineVerdict,
) -> Option<(Response<HyperBoxBody>, Outcome)> {
    match verdict {
        PipelineVerdict::Allow => None,
        PipelineVerdict::Block { rule_id, reason } => {
            warn!(
                request_id = %ctx.request_id,
                rule_id = %rule_id,
                reason = %reason,
                score = ctx.score,
                score_contributions = %contributions_json(ctx),
                "request blocked"
            );
            Some((
                Response::builder()
                    .status(403)
                    .body(full_body("Forbidden"))
                    .unwrap(),
                Outcome::Blocked,
            ))
        }
        PipelineVerdict::Reject { rule_id, reason, status, retry_after } => {
            warn!(
                request_id = %ctx.request_id,
                rule_id = %rule_id,
                reason = %reason,
                status = status,
                score_contributions = %contributions_json(ctx),
                "request rejected"
            );
            // Reason phrase + metric outcome by status: 429 rate-limit, 400 illegal framing
            // (request smuggling). Block (403 detection) is a separate arm above.
            let (body, outcome) = match status {
                429 => ("Too Many Requests", Outcome::RateLimited),
                400 => ("Bad Request", Outcome::BadRequest),
                _ => ("Rejected", Outcome::BadRequest),
            };
            let mut builder = Response::builder().status(status);
            if let Some(secs) = retry_after {
                builder = builder.header("retry-after", secs.to_string());
            }
            Some((builder.body(full_body(body)).unwrap(), outcome))
        }
    }
}

/// Warn when the body budget holds few whole bodies of `max_body_size` at once: more large
/// uploads at the same time than that wait, then get 503.
fn warn_if_few_whole_bodies(budget: usize, max_body_size: usize) {
    if let Some(n) = body_budget::whole_bodies(budget, max_body_size) {
        if n < body_budget::FEW_WHOLE_BODIES {
            warn!(
                budget_bytes = budget,
                max_body_size = max_body_size,
                whole_bodies = n,
                "the request-body budget holds fewer than {} whole bodies of max_body_size at once: more large uploads at the same time wait, then get 503 (raise limits.body_budget_bytes or the container memory limit, or lower max_body_size)",
                body_budget::FEW_WHOLE_BODIES
            );
        }
    }
}

/// Why a request body was not read whole.
#[derive(Clone, Copy, Debug)]
enum BodyCut {
    /// Over `max_body_size`: the parser-limit policy (`on_parser_limit`).
    TooLarge,
    /// No room in the body budget or the client's share.
    Refused(Refusal),
    /// Under the minimum rate, or idle for too long.
    Stalled(Stall),
}

/// The client IP as `[network]` resolves it, from the request head alone: the body has not been
/// read yet. The same resolution `build_context` does afterwards.
fn resolve_client_ip(
    parts: &hyper::http::request::Parts,
    client_addr: SocketAddr,
    ip_resolver: &ClientIpResolver,
) -> std::net::IpAddr {
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(name, value)| value.to_str().ok().map(|v| (name.to_string(), v.to_string())))
        .collect();
    ip_resolver.resolve(client_addr.ip(), &headers).ip
}

/// A body refused by the budget or too slow. Blocking: 503 + `Retry-After` (no room: the client
/// may retry) or 408 (too slow); nothing is forwarded. Detection-only never denies: the request
/// is forwarded uninspected, its body streamed (what was read, then the rest), so it costs no
/// more memory than it already holds.
async fn body_cut_short<B>(
    state: &StaticState,
    rel: &Reloadable,
    parts: &hyper::http::request::Parts,
    client_addr: SocketAddr,
    ctx: &RequestContext,
    body: PrefixedBody<B>,
    cut: BodyCut,
) -> Result<(Response<HyperBoxBody>, Outcome), Box<dyn std::error::Error + Send + Sync>>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Unpin + Send + Sync + 'static,
{
    let (reason, label) = match cut {
        BodyCut::Refused(r) => (r as usize, r.label()),
        BodyCut::Stalled(s) => (s as usize, s.label()),
        BodyCut::TooLarge => unreachable!("handled by on_parser_limit"),
    };
    let read: usize = body.prefix.iter().map(Bytes::len).sum();
    if rel.mode == WafMode::Blocking {
        state.metrics.body_rejected(reason, inspection::Action::Rejected);
        let response = match cut {
            BodyCut::Stalled(_) => {
                warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ctx.client_ip,
                    reason = label,
                    read = read,
                    "request body too slow: 408"
                );
                (
                    Response::builder().status(408).body(full_body("Request Timeout")).unwrap(),
                    Outcome::BadRequest,
                )
            }
            _ => {
                warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ctx.client_ip,
                    reason = label,
                    read = read,
                    "no room in the request-body budget: 503"
                );
                (
                    Response::builder()
                        .status(503)
                        .header("retry-after", OVERLOAD_RETRY_AFTER_SECS.to_string())
                        .body(full_body("Service Unavailable"))
                        .unwrap(),
                    Outcome::Overloaded,
                )
            }
        };
        return Ok(response);
    }
    state.metrics.body_rejected(reason, inspection::Action::Skipped);
    warn!(
        request_id = %ctx.request_id,
        client_ip = %ctx.client_ip,
        reason = label,
        read = read,
        "request body refused or too slow: forwarding UNINSPECTED, streamed (detection-only)"
    );
    let path_and_query = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/").to_string();
    info!(
        request_id = %ctx.request_id,
        method = %ctx.method,
        path = %path_and_query,
        client_ip = %ctx.client_ip,
        "→ request"
    );
    forward_to_backend(state, rel, parts, &path_and_query, ForwardBody::Streamed(body.boxed()), client_addr, ctx).await
}

async fn try_forward(
    req: Request<Incoming>,
    state: &StaticState,
    client_addr: SocketAddr,
) -> Result<(Response<HyperBoxBody>, Outcome), Box<dyn std::error::Error + Send + Sync>> {
    // Load the current config snapshot ONCE per request (atomic): the whole
    // request runs against this `Reloadable`, immune to a concurrent reload.
    let rel = state.current();

    let (parts, body) = req.into_parts();
    // Read the body for inspection AND keep any trailers (gRPC carries `grpc-status` in
    // HTTP/2 trailers); they are relayed to the backend, never inspected. Reading stops past
    // `max_body_size`: such a body is never buffered whole. It is charged to the body budget
    // (and its client's share, when one is set) as it arrives, and must keep its pace.
    let client = (rel.body.per_client > 0)
        .then(|| (resolve_client_ip(&parts, client_addr, &rel.ip_resolver), rel.body.per_client));
    let mut charge = Charge::new(Arc::clone(&state.body_budget), client, rel.body.wait);
    // h1 pays its read credit ahead and has a deadline for the first byte; h2 neither (its
    // frames are charged once they are in memory, so a stream that sends nothing holds nothing).
    let (frame_credit, pace) = match parts.version {
        hyper::Version::HTTP_2 => (body_budget::FRAME_CREDIT_H2, rel.body.pace.without_first_byte()),
        _ => (body_budget::FRAME_CREDIT_H1, rel.body.pace),
    };
    let (body_bytes, req_trailers, cut) = match read_body(body, rel.max_body_size, frame_credit, &mut charge, &pace).await? {
        ReadBody::Complete(bytes, trailers) => (bytes, trailers, None),
        ReadBody::TooLarge(read, rest) => (Bytes::new(), None, Some((read, rest, BodyCut::TooLarge))),
        ReadBody::Refused(read, rest, refusal) => (Bytes::new(), None, Some((read, rest, BodyCut::Refused(refusal)))),
        ReadBody::Stalled(read, rest, stall) => (Bytes::new(), None, Some((read, rest, BodyCut::Stalled(stall)))),
    };

    let mut ctx = build_context(&parts, &body_bytes, client_addr, &rel.ip_resolver);

    // Connection-phase modules (rate limiting) run BEFORE normalization, so
    // flood traffic is rejected without paying for Fase 2 parsing.
    let connection_verdict = rel.pipeline.run_connection(&mut ctx);
    if let Some(denied) = deny_response(&ctx, connection_verdict) {
        return Ok(denied);
    }

    // A body refused by the budget or too slow: 503 / 408 when blocking, streamed through
    // uninspected when detection-only (which never denies, as for a full inspection lane).
    let cut = match cut {
        Some((read, rest, BodyCut::TooLarge)) => Some((read, rest)),
        Some((read, rest, short)) => {
            let body = PrefixedBody { prefix: read.into(), rest, charge: Some(charge) };
            return body_cut_short(state, &rel, &parts, client_addr, &ctx, body, short).await;
        }
        None => None,
    };

    // A body over `max_body_size`: the parser-limit policy, as the normalizer applies it to a
    // body it reads whole. `fail_closed` → 400; `fail_open` → forward UNINSPECTED, streamed.
    if let Some((read, rest)) = cut {
        let read_bytes: usize = read.iter().map(Bytes::len).sum();
        match rel.resilience.on_parser_limit {
            FailMode::FailClosed => {
                warn!(
                    request_id = %ctx.request_id,
                    limit = rel.max_body_size,
                    read = read_bytes,
                    policy = ?FailMode::FailClosed,
                    "request body over max_body_size: rejecting (on_parser_limit)"
                );
                return Ok((
                    Response::builder()
                        .status(400)
                        .body(full_body("Bad Request"))
                        .unwrap(),
                    Outcome::BadRequest,
                ));
            }
            FailMode::FailOpen => {
                warn!(
                    request_id = %ctx.request_id,
                    limit = rel.max_body_size,
                    read = read_bytes,
                    policy = ?FailMode::FailOpen,
                    "request body over max_body_size: forwarding UNINSPECTED (on_parser_limit)"
                );
                let path_and_query = parts
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/")
                    .to_string();
                let body = PrefixedBody { prefix: read.into(), rest, charge: Some(charge) }.boxed();
                return forward_to_backend(state, &rel, &parts, &path_and_query, ForwardBody::Streamed(body), client_addr, &ctx).await;
            }
        }
    }

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();

    // Normalization + inspection: inline on this worker for a small request, else on a thread
    // of its lane, so an expensive body cannot hold the workers (`inspection.rs`).
    let bytes = inspection::inspected_bytes(&ctx);
    let mut ctx = match inspection::lane_for(&rel.inspection, bytes) {
        None => {
            state.metrics.inspection_inline();
            match inspect_request(&rel, ctx, &path_and_query) {
                Inspected::Denied(denied) => return Ok(denied),
                Inspected::Passed(ctx) => *ctx,
            }
        }
        Some(lane) => match state
            .lanes
            .admit(lane, rel.inspection.queue_timeout(), rel.inspection.max_queue)
            .await
        {
            Ok(slot) => {
                let request_id = ctx.request_id.clone();
                let job_rel = Arc::clone(&rel);
                let job_path = path_and_query.clone();
                // The slot moves into the job: the lane thread stays counted until the
                // inspection ends, even if this request is dropped while waiting for it.
                let job = tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    inspect_request(&job_rel, ctx, &job_path)
                });
                match job.await {
                    Ok(Inspected::Denied(denied)) => return Ok(denied),
                    Ok(Inspected::Passed(ctx)) => *ctx,
                    // A panic outside the modules (they are isolated in the pipeline), e.g. in
                    // the normalizer: the request's context is gone with the job.
                    Err(e) => {
                        error!(
                            request_id = %request_id,
                            error = %e,
                            policy = ?rel.resilience.on_internal_error,
                            "inspection job failed; applying on_internal_error policy"
                        );
                        if rel.resilience.on_internal_error == FailMode::FailClosed && rel.mode == WafMode::Blocking {
                            return Ok((
                                Response::builder()
                                    .status(403)
                                    .body(full_body("Forbidden"))
                                    .unwrap(),
                                Outcome::InternalError,
                            ));
                        }
                        let mut ctx = build_context(&parts, &body_bytes, client_addr, &rel.ip_resolver);
                        ctx.request_id = request_id;
                        warn!(request_id = %ctx.request_id, "forwarding UNINSPECTED (on_internal_error)");
                        ctx
                    }
                }
            }
            Err(refused) => {
                if rel.mode == WafMode::Blocking {
                    // Never forwarded uninspected: the client is told to retry.
                    state.metrics.inspection_rejected(lane, refused.reason, inspection::Action::Rejected);
                    warn!(
                        request_id = %ctx.request_id,
                        client_ip = %ctx.client_ip,
                        lane = lane.label(),
                        bytes = bytes,
                        waited_ms = refused.waited.as_millis() as u64,
                        reason = refused.reason.label(),
                        "inspection pool saturated: 503"
                    );
                    return Ok((
                        Response::builder()
                            .status(503)
                            .header("retry-after", OVERLOAD_RETRY_AFTER_SECS.to_string())
                            .body(full_body("Service Unavailable"))
                            .unwrap(),
                        Outcome::Overloaded,
                    ));
                }
                // Detection-only never denies, for overload either: forwarded uninspected.
                state.metrics.inspection_rejected(lane, refused.reason, inspection::Action::Skipped);
                warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ctx.client_ip,
                    lane = lane.label(),
                    bytes = bytes,
                    waited_ms = refused.waited.as_millis() as u64,
                    reason = refused.reason.label(),
                    "inspection skipped: pool saturated, forwarding UNINSPECTED (detection-only)"
                );
                info!(
                    request_id = %ctx.request_id,
                    method = %ctx.method,
                    path = %path_and_query,
                    client_ip = %ctx.client_ip,
                    "→ request"
                );
                ctx
            }
        },
    };

    // Inspection is over. What the normalizer derived (decoded copies of the fields and of the
    // body, the parsed body) is not needed to forward the request, nor is the context's handle
    // on the body (the forwarded one is `body_bytes`, released once it is sent); dropped here,
    // they no longer live for the whole backend round-trip (AUDIT-MEM D2).
    ctx.normalized = Default::default();
    ctx.body = Bytes::new();

    forward_to_backend(state, &rel, &parts, &path_and_query, ForwardBody::Buffered(body_bytes, req_trailers), client_addr, &ctx).await
}

/// Retry-After of a 503 for an inspection lane that stayed full: a request waits up to
/// `queue_timeout_ms` (2 s by default) before getting it, so one second later is the earliest
/// retry with a fair chance, without inviting an immediate one.
const OVERLOAD_RETRY_AFTER_SECS: u64 = 1;

/// The outcome of normalizing and inspecting one request.
enum Inspected {
    /// Refused: the response to send.
    Denied((Response<HyperBoxBody>, Outcome)),
    /// To forward, with its context.
    Passed(Box<RequestContext>),
}

/// Normalize and inspect `ctx`: CPU only, no I/O, so it runs inline on an async worker or on a
/// lane thread (`try_forward`) with the same result.
fn inspect_request(rel: &Reloadable, mut ctx: RequestContext, path_and_query: &str) -> Inspected {
    // Parser-limit policy (Fase 6 / Pillar 2): on a normalization failure
    // (limits exceeded / malformed input) `fail_closed` → 400; `fail_open` →
    // forward UNINSPECTED (logged loudly), trading inspection for availability.
    let normalized_ok = match rel.normalizer.normalize(&mut ctx) {
        Ok(()) => true,
        Err(e) => match rel.resilience.on_parser_limit {
            FailMode::FailClosed => {
                warn!(
                    request_id = %ctx.request_id,
                    error = %e,
                    policy = ?FailMode::FailClosed,
                    "normalization failed: rejecting (on_parser_limit)"
                );
                return Inspected::Denied((
                    Response::builder()
                        .status(400)
                        .body(full_body("Bad Request"))
                        .unwrap(),
                    Outcome::BadRequest,
                ));
            }
            FailMode::FailOpen => {
                warn!(
                    request_id = %ctx.request_id,
                    error = %e,
                    policy = ?FailMode::FailOpen,
                    "normalization failed: forwarding UNINSPECTED (on_parser_limit)"
                );
                false
            }
        },
    };

    info!(
        request_id = %ctx.request_id,
        method = %ctx.method,
        path = %path_and_query,
        client_ip = %ctx.client_ip,
        "→ request"
    );

    // Skip inspection when normalization failed under fail_open (no canonical
    // data to inspect); the request is forwarded uninspected.
    if normalized_ok {
        // Fast-path (Fase 7 / Pillar 3): the prefilter decides whether any content
        // rule *could* match the canonical surface. If not, `run_inspection_gated`
        // skips inspection and returns Allow with an identical decision log. Sound
        // by construction (the scope-aware union is the OR of every active rule);
        // equivalence is proven on the corpus oracle through this same gate.
        let inspect = rel.prefilter.is_candidate(&ctx);
        let inspection_verdict = rel.pipeline.run_inspection_gated(&mut ctx, inspect);
        if let Some(denied) = deny_response(&ctx, inspection_verdict) {
            return Inspected::Denied(denied);
        }
    }
    Inspected::Passed(Box::new(ctx))
}

/// The SINGLE forwarding path. Both the inspecting handler (`try_forward`) and the
/// `#[doc(hidden)]` passthrough seam (`try_passthrough`) call it, so the (c) load-test's
/// no-WAF leg cannot drift from production forwarding — the §13 duplicate-path risk is
/// removed at the root, not mitigated. Behaviour is unchanged vs the inlined version
/// (proven by the `passthrough_*` integration tests, green before and after the extract).
// Forwarding intrinsically threads many request facets (config snapshot, parts, payload +
// trailers, peer, context); bundling them into a struct would only move the list, not
// shorten the data this single forwarding path needs.
#[allow(clippy::too_many_arguments)]
async fn forward_to_backend(
    state: &StaticState,
    rel: &Reloadable,
    parts: &hyper::http::request::Parts,
    path_and_query: &str,
    body: ForwardBody,
    client_addr: SocketAddr,
    ctx: &RequestContext,
) -> Result<(Response<HyperBoxBody>, Outcome), Box<dyn std::error::Error + Send + Sync>> {
    let backend_uri: Uri = format!("{}{}", rel.backend, path_and_query).parse()?;
    let is_grpc = is_grpc_request(parts);

    let mut builder = Request::builder()
        .method(parts.method.clone())
        .uri(backend_uri);

    for (name, value) in &parts.headers {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            builder = builder.header(name, value);
        }
    }
    // XFF hop record: append the address THIS proxy actually saw (the peer), not
    // the resolved client IP — that would corrupt the forwarded chain semantics.
    builder = builder.header("x-forwarded-for", client_addr.ip().to_string());
    builder = builder.header("x-request-id", ctx.request_id.as_str());
    // gRPC requires `TE: trailers` on the request (stripped above as hop-by-hop) so the
    // backend negotiates trailer delivery — re-add it for gRPC targets only.
    if is_grpc {
        builder = builder.header("te", "trailers");
    }

    // gRPC: relay the request trailers and forward over the dedicated h2c client. Non-gRPC:
    // a plain `Full` body over the existing h1 client — byte-identical to before. A streamed
    // (oversized, uninspected) body carries its own trailers.
    let client = if is_grpc { &state.grpc_client } else { &state.client };
    let fwd_body = match body {
        ForwardBody::Buffered(data, trailers) if is_grpc => body_with_trailers(data, trailers),
        ForwardBody::Buffered(data, _) => full_body(data),
        ForwardBody::Streamed(body) => body,
    };
    let fwd_req = builder.body(fwd_body)?;

    // Upstream round-trip under a hard timeout so a stalled origin cannot pin the
    // worker. Connection/timeout failures apply on_upstream_error (502/503),
    // returned here rather than bubbling to the generic 502 in `handle`.
    let upstream = tokio::time::timeout(rel.resilience.upstream_timeout(), async {
        let resp = client.request(fwd_req).await?;
        let (resp_parts, resp_body) = resp.into_parts();
        // Keep the response trailers (gRPC `grpc-status`/`grpc-message`); they are relayed,
        // not inspected. A non-gRPC h1 response has none → `None` → a plain body downstream.
        let (resp_bytes, resp_trailers) = collect_with_trailers(resp_body).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((resp_parts, resp_bytes, resp_trailers))
    })
    .await;

    let (resp_parts, resp_bytes, resp_trailers) = match upstream {
        Ok(Ok(triple)) => triple,
        Ok(Err(e)) => {
            return Ok((
                upstream_error_response(ctx, &rel.resilience, &e.to_string()),
                Outcome::UpstreamError,
            ))
        }
        Err(_elapsed) => {
            return Ok((
                upstream_error_response(ctx, &rel.resilience, "upstream timeout"),
                Outcome::UpstreamError,
            ))
        }
    };

    info!(
        request_id = %ctx.request_id,
        status = %resp_parts.status,
        score = ctx.score,
        "← response"
    );

    Ok((
        Response::from_parts(resp_parts, body_with_trailers(resp_bytes, resp_trailers)),
        Outcome::Allowed,
    ))
}

/// `#[doc(hidden)]` passthrough seam: build the context and forward, SKIPPING the
/// connection phase, normalization and inspection. The WAF-overhead delta the (c)
/// load-test publishes = (inspecting leg) − (this leg) = normalize + detect, measured
/// against the identical `forward_to_backend`. `build_context` runs in BOTH legs (shared
/// proxy machinery) so it cancels in the delta. Reached only via `bind_passthrough`; no
/// `config.toml` field selects it.
async fn try_passthrough(
    req: Request<Incoming>,
    state: &StaticState,
    client_addr: SocketAddr,
) -> Result<(Response<HyperBoxBody>, Outcome), Box<dyn std::error::Error + Send + Sync>> {
    let rel = state.current();
    let (parts, body) = req.into_parts();
    let (body_bytes, req_trailers) = collect_with_trailers(body).await?;
    let ctx = build_context(&parts, &body_bytes, client_addr, &rel.ip_resolver);
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    forward_to_backend(state, &rel, &parts, &path_and_query, ForwardBody::Buffered(body_bytes, req_trailers), client_addr, &ctx).await
}

async fn handle(
    req: Request<Incoming>,
    state: Arc<StaticState>,
    client_addr: SocketAddr,
) -> Result<Response<HyperBoxBody>, Infallible> {
    // Dispatch on the (config-unreachable) handler mode. `Inspect` is production; the
    // `try_forward` decision path is unchanged. `Passthrough` is the bench seam.
    let start = Instant::now();
    let result = match state.mode {
        HandlerMode::Inspect => try_forward(req, &state, client_addr).await,
        HandlerMode::Passthrough => try_passthrough(req, &state, client_addr).await,
    };
    // Single recording point (pure side effect): the inner path classifies the Outcome;
    // an unexpected error here is the WAF's OWN failure → `internal_error`, distinct from the
    // structured upstream 502/503 already classified inside `forward_to_backend`.
    let (resp, outcome) = match result {
        Ok((resp, outcome)) => (resp, outcome),
        Err(e) => {
            error!(error = %e, client_ip = %client_addr.ip(), "forwarding error");
            let resp = Response::builder()
                .status(502)
                .body(full_body("Bad Gateway"))
                .unwrap();
            (resp, Outcome::InternalError)
        }
    };
    state.metrics.record(outcome, start.elapsed());
    Ok(resp)
}

pub struct Proxy {
    listener: TcpListener,
    state: Arc<StaticState>,
    /// Dedicated `/metrics` listener (`Some` ⇒ `[metrics].enabled`). Bound at `bind` for
    /// fail-fast; the server task is spawned by `run`. NEVER the data port (serving internal
    /// posture there would be an info leak and would be inspected by the WAF itself).
    metrics_listener: Option<TcpListener>,
}

/// Build the enabled built-in modules from config. The rate limiter is given the
/// SHARED bucket store so its throttle state survives a reload.
fn build_modules(config: &Config, rl_state: &RateLimitState) -> Vec<Box<dyn WafModule>> {
    let mut modules: Vec<Box<dyn WafModule>> = vec![Box::new(NoopLogger)];
    // Framing validation runs first among Connection-phase modules: illegal
    // framing is refused before it is even counted against the rate limit.
    if config.modules.request_smuggling.enabled {
        modules.push(Box::new(RequestSmugglingModule::new()));
    }
    if config.rate_limit.enabled {
        modules.push(Box::new(RateLimitModule::with_state(rl_state.clone())));
    }
    if config.modules.sqli.enabled {
        modules.push(Box::new(SqliModule::new()));
    }
    if config.modules.xss.enabled {
        modules.push(Box::new(XssModule::new()));
    }
    if config.modules.path_traversal.enabled {
        modules.push(Box::new(PathTraversalModule::new()));
    }
    if config.modules.rce.enabled {
        modules.push(Box::new(RceModule::new()));
    }
    if config.modules.lfi_rfi.enabled {
        modules.push(Box::new(LfiRfiModule::new()));
    }
    if config.modules.ssrf.enabled {
        modules.push(Box::new(SsrfModule::new()));
    }
    if config.modules.ldap.enabled {
        modules.push(Box::new(LdapModule::new()));
    }
    if config.modules.nosql.enabled {
        modules.push(Box::new(NosqlModule::new()));
    }
    if config.modules.mail.enabled {
        modules.push(Box::new(MailModule::new()));
    }
    if config.modules.ssti.enabled {
        modules.push(Box::new(SstiModule::new()));
    }
    if config.modules.scanner.enabled {
        modules.push(Box::new(ScannerModule::new()));
    }
    if config.modules.ssi.enabled {
        modules.push(Box::new(SsiModule::new()));
    }
    if config.modules.xxe.enabled {
        modules.push(Box::new(XxeModule::new()));
    }
    if config.modules.header_injection.enabled {
        modules.push(Box::new(HeaderInjectionModule::new()));
    }
    if config.modules.evasion.enabled {
        modules.push(Box::new(EvasionModule::new()));
    }
    if config.modules.graphql.enabled {
        modules.push(Box::new(GraphqlModule::new()));
    }
    if config.modules.grpc.enabled {
        modules.push(Box::new(GrpcModule::new()));
    }
    if config.modules.crs.enabled {
        modules.push(Box::new(load_crs_module(&config.modules.crs.files)));
    }
    if config.modules.wasm.enabled {
        for plugin in &config.modules.wasm.plugins {
            if let Some(m) = load_wasm_plugin(plugin, &config.modules.wasm) {
                modules.push(Box::new(m));
            }
        }
    }
    modules
}

/// Load one Proxy-Wasm plugin. A plugin whose file is unreadable or whose `.wasm` cannot be
/// compiled/instantiated is logged loudly and skipped (fail-open at LOAD, like CRS — the
/// runtime posture is fail-closed per request). The import report is logged so the operator
/// sees the coverage, and a plugin relying on stubbed (semantic) host calls is flagged
/// **DEGRADED** but still loaded — the operator decides (policy D3=A, paletto #4).
fn load_wasm_plugin(
    plugin: &waf_core::WasmPluginConfig,
    cfg: &waf_core::WasmConfig,
) -> Option<WasmModule> {
    let bytes = match std::fs::read(&plugin.path) {
        Ok(b) => b,
        Err(e) => {
            error!(file = %plugin.path, error = %e, "WASM: cannot read plugin (skipped)");
            return None;
        }
    };
    let name = plugin_name(&plugin.path);
    let opts = WasmOptions {
        pool_size: cfg.pool_size,
        fuel_per_request: cfg.fuel_per_request,
        max_memory_bytes: cfg.max_memory_bytes,
        checkout_timeout: std::time::Duration::from_millis(cfg.checkout_timeout_ms),
    };
    let config_bytes = plugin.config.as_deref().unwrap_or("").as_bytes();
    match WasmModule::from_bytes(&name, &bytes, config_bytes, &opts) {
        Ok((module, report)) => {
            // Informational at boot; the loud "degraded" signal is emitted at runtime the
            // first time the plugin actually invokes a stubbed semantic host call.
            info!(plugin = %name, "{}", report.summary());
            Some(module)
        }
        Err(e) => {
            error!(file = %plugin.path, error = %e, "WASM: plugin failed to load (skipped)");
            None
        }
    }
}

/// Derive a short plugin name from its path (file stem), for log correlation and `rule_id`.
fn plugin_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("plugin")
        .to_string()
}

/// Read the configured CRS `seclang` files (in order), concatenate them and build the
/// [`CrsModule`]. An unreadable file is logged loudly and skipped — CRS is an additive
/// detection layer (default off), so a missing import file fails open (consistent with
/// `resilience.on_config_error` = fail-open) rather than taking down the proxy; the boot
/// log makes the gap explicit. The loaded/skipped report and the skipped-rule reasons are
/// logged so the operator sees exactly what coverage they got (policy D3=A).
fn load_crs_module(files: &[String]) -> CrsModule {
    let mut combined = String::new();
    for path in files {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                combined.push_str(&text);
                combined.push('\n');
            }
            Err(e) => error!(file = %path, error = %e, "CRS import: cannot read file (skipped)"),
        }
    }
    let module = CrsModule::from_source(&combined);
    info!(files = files.len(), "{}", module.report());
    if !module.skipped().is_empty() {
        warn!(
            skipped = module.skipped().len(),
            "CRS import: some rules fall outside the supported subset (see debug logs for reasons)"
        );
        for s in module.skipped() {
            debug!(id = ?s.id, line = s.line_no, reason = %s.reason, "CRS import: rule skipped");
        }
    }
    module
}

/// Build the full config-derived state as a unit (rules recompiled, CIDR
/// re-parsed). Used at startup AND on every reload, so reload gets exactly the
/// same construction path — no mixed state. `extra` modules are appended after the
/// built-ins (test seam; they are NOT carried across a reload).
fn build_reloadable(
    config: &Config,
    rl_state: RateLimitState,
    extra: Vec<Box<dyn WafModule>>,
) -> Reloadable {
    let mut modules = build_modules(config, &rl_state);
    modules.extend(extra);
    let pipeline = Pipeline::new(config, modules);

    // PL4 is "empty but legal": warn that a paranoia_level above the highest
    // shipped rule activates no extra rules (forward-compatible).
    if config.waf.paranoia_level > waf_detection::HIGHEST_RULE_PARANOIA {
        warn!(
            paranoia_level = config.waf.paranoia_level,
            highest_rule_paranoia = waf_detection::HIGHEST_RULE_PARANOIA,
            "paranoia_level exceeds the highest existing rule paranoia: no additional rules are activated"
        );
    }
    let ip_resolver = ClientIpResolver::from_config(&config.network);
    if ip_resolver.trusted_count() < config.network.trusted_proxies.len() {
        warn!(
            configured = config.network.trusted_proxies.len(),
            valid = ip_resolver.trusted_count(),
            "some trusted_proxies CIDR entries were invalid and skipped"
        );
    }

    Reloadable {
        backend: config.proxy.backend.trim_end_matches('/').to_string(),
        max_body_size: config.limits.max_body_size,
        normalizer: Normalizer::new(&config.limits),
        pipeline,
        // Same construction point + config snapshot as the pipeline above.
        prefilter: ContentPrefilter::new(config.waf.paranoia_level),
        ip_resolver,
        resilience: config.resilience,
        mode: config.waf.mode,
        inspection: config.inspection.clone(),
        body: BodyLimits::from_config(&config.limits),
    }
}

/// The CPUs available to the process: how many inspections ran at once when they all ran on
/// the async workers, and the default size of the large lane.
fn available_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

impl Proxy {
    /// Bind a proxy from config with the default extension surface (built-in
    /// modules, in-memory rate-limit store, file-based TLS cert). For embedding —
    /// injecting a custom store or extra modules — use [`Proxy::builder`].
    pub async fn bind(config: &Config) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::builder(config).build().await
    }

    /// Start configuring a proxy with injectable extension points (the stable
    /// embedding API): extra detection modules and the rate-limit [`StateStore`].
    /// Every seam has a default, so `Proxy::builder(cfg).build()` equals
    /// [`Proxy::bind`].
    pub fn builder(config: &Config) -> ProxyBuilder<'_> {
        ProxyBuilder {
            config,
            modules: Vec::new(),
            state_store: None,
            cert_source: None,
            module_factory: None,
            mode: HandlerMode::Inspect,
        }
    }

    /// Bind with extra detection modules appended after the built-in set.
    ///
    /// Internal seam kept for integration tests (inject a panicking module to verify
    /// Pillar-2 isolation). The stable public equivalent is
    /// `Proxy::builder(cfg).modules(..).build()`.
    #[doc(hidden)]
    pub async fn bind_with_modules(
        config: &Config,
        extra: Vec<Box<dyn WafModule>>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::bind_inner(config, extra, HandlerMode::Inspect, None, None, None).await
    }

    /// `#[doc(hidden)]` bench seam: bind a proxy that FORWARDS WITHOUT inspecting (no
    /// connection phase, no normalization, no detection) — the no-WAF leg of the Fase 9
    /// (c) load-test, sharing `forward_to_backend` with the real path. Not a production
    /// surface: no `config.toml` field selects it, only this constructor does.
    #[doc(hidden)]
    pub async fn bind_passthrough(
        config: &Config,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::bind_inner(config, Vec::new(), HandlerMode::Passthrough, None, None, None).await
    }

    async fn bind_inner(
        config: &Config,
        extra: Vec<Box<dyn WafModule>>,
        mode: HandlerMode,
        state_store: Option<RateLimitState>,
        cert_source: Option<Arc<dyn TlsCertSource>>,
        module_factory: Option<Arc<ModuleFactory>>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        // `config::load` checks these too; a `Config` built in code reaches here unchecked.
        body_budget::validate(&config.limits)?;
        let listener = TcpListener::bind(config.proxy.listen).await?;
        let listen_addr = listener.local_addr()?;
        let client: Client<HttpConnector, HyperBoxBody> =
            Client::builder(TokioExecutor::new()).build(HttpConnector::new());
        // Dedicated h2c client for gRPC backends (prior-knowledge HTTP/2 over cleartext).
        let grpc_client: Client<HttpConnector, HyperBoxBody> =
            Client::builder(TokioExecutor::new()).http2_only(true).build(HttpConnector::new());

        // Build the TLS terminator BEFORE serving: a required cert that cannot be loaded
        // is a fatal boot error (fail-closed), never a silent downgrade to cleartext. An
        // injected cert source (e.g. enterprise ACME/mTLS) replaces the default file source.
        let tls_acceptor = tls::acceptor_from_source(&config.tls, cert_source)
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
        if tls_acceptor.is_some() {
            info!(listen = %listen_addr, alpn = ?config.tls.alpn, "TLS termination enabled");
        }

        // The rate-limiter bucket store lives here (process lifetime), shared into
        // every (re)built pipeline so reloads never reset the throttle. The
        // tracked-key cap is fixed at boot (the store outlives reloads). An injected
        // store (e.g. enterprise Redis) replaces the default in-memory one.
        let rl_state = state_store
            .unwrap_or_else(|| RateLimitState::in_memory(config.rate_limit.max_tracked_keys));

        // Injected modules (core 0.3): the static `.add_module` extras first, then the factory's
        // output. The factory is the SINGLE source of reload-surviving modules, so it also runs
        // at boot here — a boot-time error is fatal (fail-closed), the same posture an embedder
        // had when it built these modules inline before passing them in.
        let mut extra_total = extra;
        if let Some(factory) = &module_factory {
            extra_total.extend(factory()?);
        }
        let reloadable = build_reloadable(config, rl_state.clone(), extra_total);

        // Metrics (B1): a dedicated `/metrics` listener bound here for fail-fast (a busy
        // port is a boot error, never a silent miss). Loopback by default; NEVER the data
        // port. Counters live process-wide and survive reloads.
        let metrics = Arc::new(Metrics::new());

        // The inspection lanes (process lifetime). Their threads come from tokio's blocking pool;
        // the lanes cap how many run at once.
        let cpus = available_cpus();
        let lanes = inspection::Lanes::new(
            config.inspection.medium_threads(cpus),
            config.inspection.large_threads(cpus),
            Arc::clone(&metrics),
        );
        info!(
            inline_max_bytes = config.inspection.inline_max_bytes,
            medium_threads = lanes.threads(inspection::Lane::Medium),
            large_min_bytes = config.inspection.large_min_bytes,
            large_threads = lanes.threads(inspection::Lane::Large),
            queue_timeout_ms = config.inspection.queue_timeout_ms,
            max_queue = config.inspection.max_queue,
            "inspection lanes"
        );

        // The request-body budget (process lifetime): sized from the container's memory limit
        // unless configured.
        let memory_limit = body_budget::container_memory_limit();
        let sizing = body_budget::size_budget(config.limits.body_budget_bytes, config.limits.max_body_size, memory_limit);
        let body_budget = Arc::new(BodyBudget::new(sizing.bytes, Arc::clone(&metrics)));
        let l = &config.limits;
        info!(
            budget_bytes = sizing.bytes,
            origin = sizing.origin.label(),
            container_memory_limit = ?memory_limit,
            per_client_bytes = l.body_budget_per_client_bytes,
            wait_ms = l.body_budget_wait_ms,
            min_rate_bytes_per_s = l.body_min_rate_bytes_per_s,
            min_rate_grace_ms = l.body_min_rate_grace_ms,
            idle_timeout_ms = l.body_idle_timeout_ms,
            first_byte_timeout_ms = l.body_first_byte_timeout_ms,
            header_read_timeout_ms = l.header_read_timeout_ms,
            h2_max_concurrent_streams = l.h2_max_concurrent_streams,
            "request-body budget"
        );
        if sizing.raised {
            warn!(
                budget_bytes = sizing.bytes,
                max_body_size = l.max_body_size,
                "request-body budget raised to max_body_size + 1, the least that lets one body be read"
            );
        } else {
            warn_if_few_whole_bodies(sizing.bytes, l.max_body_size);
        }
        if let Some(limit) = memory_limit {
            if sizing.bytes as u64 > limit / 2 {
                warn!(
                    budget_bytes = sizing.bytes,
                    container_memory_limit = limit,
                    "request-body budget above half the container memory limit: bodies being read can get the process OOM-killed"
                );
            }
        }
        if sizing.bytes == 0 {
            warn!("request-body budget disabled (limits.body_budget_bytes = 0): bodies being read are not bounded across requests");
        }

        let metrics_listener = if config.metrics.enabled {
            let l = TcpListener::bind(config.metrics.listen).await?;
            info!(listen = %l.local_addr()?, "metrics endpoint enabled (/metrics)");
            Some(l)
        } else {
            None
        };

        Ok(Self {
            listener,
            state: Arc::new(StaticState {
                client,
                grpc_client,
                listen_addr,
                rl_state,
                current: RwLock::new(Arc::new(reloadable)),
                mode,
                tls_acceptor,
                metrics,
                module_factory,
                lanes,
                body_budget,
                body_budget_configured: config.limits.body_budget_bytes,
                h2_max_streams: config.limits.h2_max_concurrent_streams,
            }),
            metrics_listener,
        })
    }

    /// A cheap, cloneable handle to hot-reload this proxy's configuration.
    /// Obtain it before `run()` (which consumes `self`); the binary wires it to
    /// SIGHUP, tests call `reload_from` directly.
    pub fn reloader(&self) -> Reloader {
        Reloader(Arc::clone(&self.state))
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Address of the metrics endpoint, when `[metrics].enabled` (tests/operability).
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_listener.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// The accept policy of this proxy for another listener of the same process, counted in the same
    /// metrics. For the health endpoint of `waf-enterprise`: not part of the API.
    #[doc(hidden)]
    pub fn accept_gate(&self, listener: &'static str) -> AcceptGate {
        AcceptGate::new(listener, Arc::clone(&self.state.metrics))
    }

    /// Serve forever (until the listening socket becomes unusable). Equivalent to
    /// [`Self::run_with_shutdown`] with a signal that never fires — the historical behaviour.
    pub async fn run(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.run_with_shutdown(std::future::pending::<()>()).await
    }

    /// Serve until `shutdown` resolves, then **gracefully drain** (core 0.5.4 seam).
    ///
    /// On the signal the listener stops accepting NEW connections and each in-flight connection
    /// is told to finish its current exchange (keep-alive disabled) and close; the method returns
    /// once every connection has drained. An embedder wires this to `SIGTERM` so a Kubernetes
    /// rolling update loses no in-flight request (the caller bounds total drain time — e.g.
    /// `terminationGracePeriodSeconds`). Additive: `run()` delegates here with a never-firing
    /// signal, so existing behaviour is unchanged.
    ///
    /// A failed `accept` does not end this method: it is retried (see `accept.rs`), whether the
    /// process is out of file descriptors or a pending connection went away. Only an unusable
    /// listening socket does, with an error, after a drain of at most 30 s.
    pub async fn run_with_shutdown(
        self,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Spawn the metrics server (B1) on its dedicated listener, if enabled. It shares the
        // process-wide `Metrics` with the datapath and is wholly separate from data serving.
        if let Some(metrics_listener) = self.metrics_listener {
            let metrics = Arc::clone(&self.state.metrics);
            tokio::spawn(serve_metrics(metrics_listener, metrics));
        }

        // `drain` broadcasts the shutdown to every live connection; `conns` counts in-flight
        // connections so we can wait for a real quiescence (not just "stopped accepting").
        let (drain_tx, drain_rx) = watch::channel(false);
        let conns = Arc::new(ConnTracker::default());
        let mut shutdown = std::pin::pin!(shutdown);
        let mut gate = AcceptGate::new("proxy", Arc::clone(&self.state.metrics));

        let failure = loop {
            let (stream, client_addr) = tokio::select! {
                accepted = gate.next(|| self.listener.accept()) => match accepted {
                    Ok(conn) => conn,
                    Err(e) => break Some(e),
                },
                _ = &mut shutdown => break None,
            };
            let state = Arc::clone(&self.state);
            let drain_rx = drain_rx.clone();
            let conns = Arc::clone(&conns);
            conns.enter();

            tokio::spawn(async move {
                // When TLS is enabled, complete the handshake first; a handshake error is
                // logged and the connection dropped (non-fatal — the listener stays up).
                // Then serve h1/h2 (TLS by ALPN, cleartext by preface) via the auto Builder.
                // Every read of the (plaintext) stream is capped (`read_cap.rs`), so an h1 body
                // chunk is never larger than the credit the body budget charged for it.
                // The acceptor is Arc-backed → cheap clone, frees `state` to move into serve.
                match state.tls_acceptor.clone() {
                    Some(acceptor) => match acceptor.accept(stream).await {
                        Ok(tls_stream) => {
                            serve_connection(TokioIo::new(ReadCap::new(tls_stream)), state, client_addr, drain_rx)
                                .await;
                        }
                        Err(e) => {
                            warn!(error = %e, client_ip = %client_addr.ip(), "TLS handshake error");
                        }
                    },
                    None => {
                        serve_connection(TokioIo::new(ReadCap::new(stream)), state, client_addr, drain_rx).await;
                    }
                }
                conns.leave();
            });
        };

        // Drain: stop accepting (listener dropped below), signal live connections to finish, and
        // wait for them to close. The caller bounds the total time (k8s SIGKILLs on overrun).
        drop(self.listener);
        let _ = drain_tx.send(true);
        if let Some(e) = failure {
            info!("draining in-flight connections before exiting");
            if tokio::time::timeout(LISTENER_FAILURE_DRAIN, conns.wait_idle()).await.is_err() {
                warn!("drain not complete in time; closing the remaining connections");
            }
            return Err(e.into());
        }
        info!("shutdown signal received; draining in-flight connections");
        conns.wait_idle().await;
        info!("drain complete; all connections closed");
        Ok(())
    }
}

/// Counts in-flight connections so `run_with_shutdown` can wait for real quiescence.
#[derive(Default)]
struct ConnTracker {
    count: AtomicUsize,
    idle: Notify,
}

impl ConnTracker {
    fn enter(&self) {
        self.count.fetch_add(1, Ordering::AcqRel);
    }
    fn leave(&self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle.notify_waiters();
        }
    }
    async fn wait_idle(&self) {
        loop {
            // Arm the notification BEFORE re-reading the count to avoid a lost wakeup.
            let armed = self.idle.notified();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            armed.await;
        }
    }
}

/// Stable builder for embedding the proxy with custom extension points. Obtain it
/// via [`Proxy::builder`]. Every seam defaults to the built-in behaviour, so a
/// builder with no overrides is identical to [`Proxy::bind`]. The enterprise plugs
/// a distributed rate-limit store or premium modules here **without forking**
/// (BOUNDARY §4).
pub struct ProxyBuilder<'a> {
    config: &'a Config,
    modules: Vec<Box<dyn WafModule>>,
    state_store: Option<RateLimitState>,
    cert_source: Option<Arc<dyn TlsCertSource>>,
    module_factory: Option<Arc<ModuleFactory>>,
    mode: HandlerMode,
}

impl<'a> ProxyBuilder<'a> {
    /// Replace the extra detection modules appended after the built-in set. These
    /// run after the built-ins and are NOT carried across a config reload.
    pub fn modules(mut self, modules: Vec<Box<dyn WafModule>>) -> Self {
        self.modules = modules;
        self
    }

    /// Append a single extra detection module (additive over [`Self::modules`]).
    pub fn add_module(mut self, module: Box<dyn WafModule>) -> Self {
        self.modules.push(module);
        self
    }

    /// Inject the rate-limit [`StateStore`] (e.g. a distributed Redis store). The
    /// store survives config reloads. Defaults to the in-memory token bucket sized
    /// from `[rate_limit].max_tracked_keys`.
    pub fn state_store(mut self, store: Arc<dyn StateStore>) -> Self {
        self.state_store = Some(RateLimitState::with_store(store));
        self
    }

    /// Inject the [`TlsCertSource`] (e.g. enterprise ACME/managed-PKI/mTLS). `[tls].enabled`
    /// and `[tls].alpn` still come from config; the source only governs cert provenance, so
    /// the config `cert_path`/`key_path` are ignored when one is injected. Defaults to the
    /// OPEN `FileCertSource` reading those paths.
    pub fn cert_source(mut self, source: Arc<dyn TlsCertSource>) -> Self {
        self.cert_source = Some(source);
        self
    }

    /// Inject a [`ModuleFactory`] that (re)builds the extra detection modules (core 0.3).
    /// Unlike [`Self::add_module`]/[`Self::modules`] (built once, dropped on a reload), the
    /// factory is re-run on every config reload, so injected modules SURVIVE a SIGHUP and are
    /// re-`init`'d. It runs at bind too (the single source of reload-surviving modules): a
    /// boot error is fatal, and a reload error aborts that reload and keeps the last-good
    /// modules. This is the seam an embedder uses to keep premium modules across reloads
    /// (BOUNDARY §4). Factory output is appended AFTER any static `.add_module` extras.
    pub fn module_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn() -> Result<Vec<Box<dyn WafModule>>, Box<dyn std::error::Error + Send + Sync>>
            + Send
            + Sync
            + 'static,
    {
        self.module_factory = Some(Arc::new(factory));
        self
    }

    /// Bind the listener and construct the proxy with the chosen seams.
    pub async fn build(self) -> Result<Proxy, Box<dyn std::error::Error + Send + Sync>> {
        Proxy::bind_inner(
            self.config,
            self.modules,
            self.mode,
            self.state_store,
            self.cert_source,
            self.module_factory,
        )
        .await
    }
}

/// Serve one connection with the auto (h1/h2) builder. Generic over the transport so the
/// SAME service runs over a plain `TcpStream` or a `TlsStream` — the protocol negotiation
/// (h1 vs h2/h2c) is entirely inside `auto::Builder`, and `handle()` stays protocol-neutral.
async fn serve_connection<I>(
    io: I,
    state: Arc<StaticState>,
    client_addr: SocketAddr,
    mut drain_rx: watch::Receiver<bool>,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let header_read_timeout = state.current().body.header_read_timeout;
    let h2_max_streams = state.h2_max_streams;
    let svc = service_fn(move |req| {
        let state = Arc::clone(&state);
        handle(req, state, client_addr)
    });
    let mut builder = auto::Builder::new(TokioExecutor::new());
    // hyper's h1 head timeout takes effect only with a timer (and panics if set without one).
    // It also closes a keep-alive connection idle for as long between two requests.
    builder.http1().timer(TokioTimer::new()).header_read_timeout(header_read_timeout);
    builder.http2().max_concurrent_streams(h2_max_streams);
    let conn = builder.serve_connection(io, svc);
    let mut conn = std::pin::pin!(conn);
    loop {
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(e) = res {
                    warn!(error = %e, client_ip = %client_addr.ip(), "connection error");
                }
                break;
            }
            // On the drain signal, tell hyper to finish the in-flight exchange, disable
            // keep-alive, and close — then await the connection to completion.
            changed = drain_rx.changed() => {
                if changed.is_err() || *drain_rx.borrow() {
                    conn.as_mut().graceful_shutdown();
                    if let Err(e) = conn.as_mut().await {
                        warn!(error = %e, client_ip = %client_addr.ip(), "connection error during drain");
                    }
                    break;
                }
            }
        }
    }
}

/// Serve the `/metrics` endpoint on its dedicated listener (B1). Plain h1; a scraper opens a
/// short connection, GETs `/metrics`, reads the text. Anything that is not `GET /metrics`
/// gets a 404 — no path reflection, no other surface.
async fn serve_metrics(listener: TcpListener, metrics: Arc<Metrics>) {
    let mut gate = AcceptGate::new("metrics", Arc::clone(&metrics));
    // It ends only if the socket is unusable (logged by the gate).
    while let Ok((stream, _)) = gate.next(|| listener.accept()).await {
        let metrics = Arc::clone(&metrics);
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let metrics = Arc::clone(&metrics);
                async move { Ok::<_, Infallible>(metrics_response(&req, &metrics)) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

/// `GET /metrics` → Prometheus text exposition; anything else → 404.
fn metrics_response(req: &Request<Incoming>, metrics: &Metrics) -> Response<HyperBoxBody> {
    if req.method() == hyper::Method::GET && req.uri().path() == "/metrics" {
        Response::builder()
            .status(200)
            .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
            .body(full_body(metrics.render()))
            .unwrap()
    } else {
        Response::builder().status(404).body(full_body("Not Found")).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_core::WafMode;

    /// The listening socket made unusable under a running proxy (`shutdown` on it: `accept` then
    /// fails with EINVAL). The request in flight must still be answered, then `run` must return an
    /// error: not exit at once, not retry for ever.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unusable_listener_drains_then_fails() {
        use std::os::fd::AsFd;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config: Config = toml::from_str(&format!(
            "[proxy]\nlisten = \"127.0.0.1:0\"\nbackend = \"http://{}\"\n[waf]\nmode = \"blocking\"\n",
            backend.local_addr().unwrap()
        ))
        .unwrap();
        let proxy = Proxy::bind(&config).await.unwrap();
        let addr = proxy.local_addr().unwrap();
        let socket = proxy.listener.as_fd().try_clone_to_owned().unwrap();
        let run = tokio::spawn(async move { proxy.run().await.map_err(|e| e.to_string()) });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        let (mut upstream, _) = backend.accept().await.unwrap();
        std::net::TcpStream::from(socket).shutdown(std::net::Shutdown::Both).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!run.is_finished(), "it returned with a request in flight");

        upstream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
        let result = tokio::time::timeout(Duration::from_secs(5), run).await.expect("still running").unwrap();
        assert!(result.is_err());
    }

    #[test]
    fn hop_by_hop_includes_connection_and_host() {
        assert!(HOP_BY_HOP.contains(&"connection"));
        assert!(HOP_BY_HOP.contains(&"host"));
        assert!(HOP_BY_HOP.contains(&"transfer-encoding"));
    }

    #[test]
    fn hop_by_hop_excludes_regular_headers() {
        assert!(!HOP_BY_HOP.contains(&"content-type"));
        assert!(!HOP_BY_HOP.contains(&"authorization"));
        assert!(!HOP_BY_HOP.contains(&"x-custom-header"));
    }

    #[test]
    fn config_parses_from_toml() {
        let raw = r#"
[proxy]
listen = "127.0.0.1:8080"
backend = "http://localhost:3000"

[waf]
mode = "detection-only"
block_threshold = 10
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(config.proxy.backend, "http://localhost:3000");
        assert_eq!(config.waf.mode, WafMode::DetectionOnly);
        assert_eq!(config.waf.block_threshold, 10);
    }

    #[test]
    fn config_uses_default_block_threshold_when_omitted() {
        let raw = r#"
[proxy]
listen = "127.0.0.1:8080"
backend = "http://localhost:3000"

[waf]
mode = "detection-only"
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(config.waf.block_threshold, 5);
    }

    #[test]
    fn config_parses_network_section() {
        let raw = r#"
[proxy]
listen = "127.0.0.1:8080"
backend = "http://localhost:3000"

[waf]
mode = "blocking"

[network]
trusted_proxies = ["10.0.0.0/8", "::1"]
client_ip_header = "X-Forwarded-For"
trusted_hops = 2
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(config.network.trusted_proxies, vec!["10.0.0.0/8", "::1"]);
        assert_eq!(config.network.client_ip_header, "X-Forwarded-For");
        assert_eq!(config.network.trusted_hops, 2);
    }

    #[test]
    fn config_network_defaults_to_failsafe_when_absent() {
        let raw = r#"
[proxy]
listen = "127.0.0.1:8080"
backend = "http://localhost:3000"

[waf]
mode = "detection-only"
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert!(config.network.trusted_proxies.is_empty());
        assert_eq!(config.network.trusted_hops, 1);
        assert_eq!(config.network.client_ip_header, "x-forwarded-for".to_string());
    }

    #[test]
    fn config_rejects_unknown_mode() {
        let raw = r#"
[proxy]
listen = "127.0.0.1:8080"
backend = "http://localhost:3000"

[waf]
mode = "unknown-mode"
"#;
        assert!(toml::from_str::<Config>(raw).is_err());
    }

    #[test]
    fn parse_cookies_splits_on_semicolon() {
        let headers = vec![("cookie".to_string(), "session=abc; user=123".to_string())];
        let cookies = parse_cookies(&headers);
        assert_eq!(cookies.len(), 2);
        assert!(cookies.contains(&("session".to_string(), "abc".to_string())));
        assert!(cookies.contains(&("user".to_string(), "123".to_string())));
    }

    #[test]
    fn parse_cookies_handles_missing_value() {
        let headers = vec![("cookie".to_string(), "flag=; token=xyz".to_string())];
        let cookies = parse_cookies(&headers);
        assert!(cookies.contains(&("flag".to_string(), "".to_string())));
        assert!(cookies.contains(&("token".to_string(), "xyz".to_string())));
    }

    #[test]
    fn parse_cookies_handles_empty_header_list() {
        assert!(parse_cookies(&[]).is_empty());
    }

    /// A body that yields the given frames, and counts how many were pulled.
    struct Frames {
        frames: std::collections::VecDeque<Frame<Bytes>>,
        pulled: Arc<AtomicUsize>,
    }

    impl Body for Frames {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            let frame = self.frames.pop_front();
            if frame.is_some() {
                self.pulled.fetch_add(1, Ordering::Relaxed);
            }
            Poll::Ready(frame.map(Ok))
        }
    }

    fn frames(chunks: usize, size: usize, trailers: bool) -> (Frames, Arc<AtomicUsize>) {
        let mut frames: std::collections::VecDeque<Frame<Bytes>> =
            (0..chunks).map(|_| Frame::data(Bytes::from(vec![b'a'; size]))).collect();
        if trailers {
            let mut t = HeaderMap::new();
            t.insert("grpc-status", "0".parse().unwrap());
            frames.push_back(Frame::trailers(t));
        }
        let pulled = Arc::new(AtomicUsize::new(0));
        (Frames { frames, pulled: Arc::clone(&pulled) }, pulled)
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap().block_on(f)
    }

    /// `read_body` with no budget and no pace: the size limit alone.
    async fn read_body_limited<B>(body: B, limit: usize) -> Result<ReadBody<B>, B::Error>
    where
        B: Body<Data = Bytes> + Unpin,
    {
        let budget = Arc::new(BodyBudget::new(0, Arc::new(Metrics::new())));
        let mut charge = Charge::new(budget, None, std::time::Duration::ZERO);
        read_body(body, limit, body_budget::FRAME_CREDIT_H2, &mut charge, &Pace::off()).await
    }

    /// The budget is full; a body of 100 KiB frames waits for room. With a credit as large as a
    /// frame it waits holding nothing; with a smaller one it pulls a frame it has not paid for.
    fn pulled_while_waiting(credit: usize) -> usize {
        block_on(async {
            let budget = Arc::new(BodyBudget::new(256 * 1024, Arc::new(Metrics::new())));
            let mut other = Charge::new(Arc::clone(&budget), None, std::time::Duration::ZERO);
            other.ensure(200 * 1024).await.unwrap();
            let (body, pulled) = frames(4, 100 * 1024, false);
            let mut charge = Charge::new(budget, None, std::time::Duration::from_millis(50));
            match read_body(body, 1 << 20, credit, &mut charge, &Pace::off()).await.unwrap() {
                ReadBody::Refused(read, _, Refusal::Budget) => assert!(read.len() <= 1),
                _ => panic!("the budget is full: refused"),
            }
            pulled.load(Ordering::Relaxed)
        })
    }

    #[test]
    fn a_body_waiting_for_room_holds_no_unpaid_frame() {
        assert_eq!(pulled_while_waiting(100 * 1024), 0);
        // The bite: a credit smaller than the frames (16 KiB against hyper's h1 chunks).
        assert_eq!(pulled_while_waiting(16 * 1024), 1);
    }

    #[test]
    fn body_of_exactly_the_limit_is_read_whole_with_trailers() {
        let (body, _) = frames(4, 1000, true);
        match block_on(read_body_limited(body, 4000)).unwrap() {
            ReadBody::Complete(bytes, trailers) => {
                assert_eq!(bytes.len(), 4000);
                assert_eq!(trailers.unwrap()["grpc-status"], "0");
            }
            _ => panic!("a body of exactly max_body_size must be accepted"),
        }
    }

    #[test]
    fn body_over_the_limit_stops_reading_at_the_limit() {
        // 1000 frames of 1000 bytes against a limit of 4000: reading must stop at the 5th frame,
        // holding at most limit + one frame, and leave the rest unread.
        let (body, pulled) = frames(1000, 1000, false);
        match block_on(read_body_limited(body, 4000)).unwrap() {
            ReadBody::TooLarge(read, rest) => {
                let held: usize = read.iter().map(Bytes::len).sum();
                assert!(held <= 4000 + 1000, "held {held} bytes");
                assert_eq!(pulled.load(Ordering::Relaxed), 5);
                assert_eq!(rest.frames.len(), 995, "the rest stays with the client");
            }
            _ => panic!("a body over max_body_size must not be read whole"),
        }
    }

    #[test]
    fn declared_length_over_the_limit_reads_nothing() {
        match block_on(read_body_limited(Full::new(Bytes::from(vec![0u8; 5000])), 4000)).unwrap() {
            ReadBody::TooLarge(read, _) => assert!(read.is_empty()),
            _ => panic!("a declared length over the limit must be refused"),
        }
    }

    #[test]
    fn oversized_body_is_forwarded_whole_in_order() {
        // The fail-open stream-through: what was read, then the rest, then the trailers.
        let (body, _) = frames(10, 100, true);
        let ReadBody::TooLarge(read, rest) = block_on(read_body_limited(body, 250)).unwrap() else {
            panic!("over the limit");
        };
        let forwarded = PrefixedBody { prefix: read.into(), rest, charge: None };
        let collected = block_on(forwarded.collect()).unwrap();
        assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
        assert_eq!(collected.to_bytes().len(), 1000);
    }

    #[test]
    fn request_id_is_unique_per_call() {
        let id1 = next_request_id();
        let id2 = next_request_id();
        assert_ne!(id1, id2);
        assert!(id1.starts_with("req-"));
    }

    /// Ids are compared across nodes and restarts, so counting is not enough. The two processes are
    /// this test binary, run again to print what `next_request_id` gives.
    #[test]
    fn two_processes_never_share_a_request_id() {
        const PRINT: &str = "WAF_TEST_PRINT_REQUEST_IDS";
        const IDS: usize = 100_000;
        if std::env::var_os(PRINT).is_some() {
            for _ in 0..IDS {
                println!("{}", next_request_id());
            }
            return;
        }
        let start = || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::two_processes_never_share_a_request_id", "--nocapture"])
                .env(PRINT, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut seen = std::collections::HashSet::new();
        for process in [start(), start()] {
            let out = process.wait_with_output().unwrap();
            assert!(out.status.success());
            let text = String::from_utf8(out.stdout).unwrap();
            // The test runner may print its own words before the first id, on the same line.
            let ids: Vec<&str> =
                text.lines().filter_map(|l| l.rsplit(' ').next()).filter(|w| w.starts_with("req-")).collect();
            assert_eq!(ids.len(), IDS);
            for id in ids {
                assert!(seen.insert(id.to_string()), "{id} was given twice");
            }
        }
    }
}
