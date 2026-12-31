// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! HTTP surface (axum). Ingest endpoint (Phase 2) + the read API (Phase 3): cluster status,
//! decision volumes, latency quantiles, event search and the per-request drill-down.
//!
//! Auth is a single static bearer token (v1) enforced on every route except `/healthz`. RBAC/SSO
//! is §8 (`waf-governance`). A formal OpenAPI spec is a follow-on; routes are documented in README.

use std::sync::Arc;

use std::convert::Infallible;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{from_fn, from_fn_with_state, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

use tower_http::services::{ServeDir, ServeFile};

use crate::config::{AlertMatch, AlertRule};
use crate::model::{Alert, FiredAlert, StoredEvent};
use crate::gov_api::{audit, MaybePrincipal};
use crate::ingest::Ingestor;
use crate::prometheus::histogram_quantile;
use crate::store::{EventFilter, Store};

/// Allowed `bucket_seconds` for the events-over-time series — a whitelist, so the endpoint cannot
/// be pushed into an arbitrarily fine/expensive aggregation.
const ALLOWED_BUCKET_SECONDS: [i64; 3] = [60, 300, 3600];
/// Hard cap on the series look-back window (7 days) — a large range on `decision_events` is costly.
const MAX_SERIES_WINDOW_SECONDS: i64 = 7 * 24 * 3600;

/// What the dashboard may load: its own files and this API, nothing inline and nothing from elsewhere. It
/// shows text written by attackers; should some of it ever reach the page as markup, it cannot run. No
/// other page may frame it either.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; \
     frame-ancestors 'none'";

/// Shared handler state.
pub struct AppState {
    pub ingestor: Ingestor,
    pub store: Store,
    /// The configured alert rules (v2), exposed read-only via `GET /api/alerts/rules`.
    pub alert_rules: Vec<AlertRule>,
    /// When `Some`, serve the built SPA from this directory (dev override; production embeds it).
    pub ui_dir: Option<String>,
    /// When `Some`, every route except the public ones requires `Authorization: Bearer <token>`.
    pub api_token: Option<String>,
    /// When `Some`, governance (§8) is enabled: the read API is gated by session/RBAC instead of the
    /// plain bearer, and the user-management + audit endpoints are mounted.
    pub governance: Option<crate::gov_api::Governance>,
    /// When `Some`, the SIEM forwarder (§9) is enabled: `(config, live status handle)` for
    /// `GET /api/siem/status`. `None` when SIEM export is off.
    pub siem: Option<(crate::config::SiemConfig, crate::siem_forward::SiemStatusHandle)>,
    /// Live change notifications for the dashboard (SSE `GET /api/stream`): the ingest handler and
    /// the evaluator publish here so connected browsers refresh without polling.
    pub bus: crate::stream::EventBus,
    /// When `Some`, the app's OpenAPI routes for classifying the API inventory (§4-B pt3 discovery);
    /// `None` ⇒ the inventory is served unclassified.
    pub api_routes: Option<crate::inventory::SpecRoutes>,
}

/// The read-observability API routes (no auth layer attached). Shared by the plain-bearer path and,
/// when governance is on, the session/RBAC-gated path (`gov_api`).
pub(crate) fn read_api() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/cluster/status", get(cluster_status))
        .route("/api/decisions/volume", get(decisions_volume))
        .route("/api/decisions/series", get(events_series))
        .route("/api/latency", get(latency))
        .route("/api/events", get(list_events))
        .route("/api/events/{request_id}", get(get_latest_event))
        .route("/api/events/rows/{id}", get(get_event))
        .route("/api/alerts", get(list_alerts))
        .route("/api/alerts/rules", get(alert_rules))
        .route("/api/alerts/{id}", get(get_alert))
        .route("/api/alerts/{id}/events", get(alert_events))
        .route("/api/siem/status", get(siem_status))
        .route("/api/inventory", get(api_inventory))
        .route("/api/inventory/drift", get(api_inventory_drift))
        .route("/api/stream", get(event_stream))
}

/// The request-capture drill-down route (§Request Capture, C4). Kept OUT of [`read_api`] because it
/// needs a stricter permission than the rest of the read API: the full captured request may hold raw
/// secrets. Governance ON gates it with `ViewCaptures` (see `gov_api`); governance OFF gates it with
/// the static bearer (the admin-equivalent). The view is audited by the handler in both wirings.
pub(crate) fn capture_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/events/{request_id}/capture", get(get_latest_event_capture))
        .route("/api/events/rows/{id}/capture", get(get_event_capture))
}

/// Build the router. `/healthz` + `/api/version` (+ the static UI, if `ui_dir` is set) are public.
/// Ingest is always bearer-gated (machine credential). The read API is gated by the plain bearer, or
/// — when governance (§8) is enabled — by session/RBAC (and the governance endpoints are mounted).
pub fn app(state: Arc<AppState>) -> Router {
    let ingest = Router::new()
        .route("/ingest/events", post(ingest_events))
        .route("/ingest/captures", post(ingest_capture))
        .route_layer(from_fn_with_state(state.clone(), require_bearer));
    let api = if state.governance.is_some() {
        crate::gov_api::governed_router(&state)
    } else {
        // Governance off: the static bearer gates everything (and is the admin-equivalent, so it may
        // manage rules too — the §7 write path is available without governance, same as the read API).
        read_api()
            .merge(crate::rule_api::manage_routes())
            .merge(crate::rule_api::agent_routes())
            .merge(capture_routes())
            .route_layer(from_fn_with_state(state.clone(), require_bearer))
    };
    #[cfg_attr(not(feature = "embed-ui"), allow(unused_mut))]
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/version", get(version))
        .route("/api/auth/config", get(auth_config))
        .merge(ingest)
        .merge(api);
    // Static SPA serving, in priority order:
    //   1. `ui_dir` set  → ServeDir from disk (development override; decoupled from `cargo build`).
    //   2. else + `embed-ui` feature → the UI embedded in the binary (single-binary production).
    //   3. else → no UI routes (API-only; a plain `cargo build` with no frontend is still valid).
    // In all cases any unmatched non-API path falls back to index.html so client-side routing works.
    if let Some(dir) = &state.ui_dir {
        let index = std::path::Path::new(dir).join("index.html");
        router = router.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
    } else {
        #[cfg(feature = "embed-ui")]
        {
            router = router.fallback(embedded::serve);
        }
    }
    router.layer(from_fn(security_headers)).with_state(state)
}

/// Add the security headers to every answer. No `Strict-Transport-Security`: this service speaks plain
/// HTTP, so that is for whoever terminates TLS in front of it.
async fn security_headers(req: Request, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    let mut set = |name: HeaderName, value: &'static str| headers.insert(name, HeaderValue::from_static(value));
    set(header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY);
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(header::REFERRER_POLICY, "no-referrer");
    if api {
        // A cache on the way would serve old data as fresh, and captured requests hold secrets.
        set(header::CACHE_CONTROL, "no-store");
    }
    res
}

/// Embedded single-binary UI (behind the `embed-ui` feature). The `ui/dist` folder is baked into the
/// binary at compile time; a plain build (feature off) has no UI routes and needs no `dist/`.
#[cfg(feature = "embed-ui")]
mod embedded {
    use axum::http::{header, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use rust_embed::RustEmbed;

    #[derive(RustEmbed)]
    #[folder = "ui/dist"]
    struct Assets;

    /// Serve an embedded asset by path; unknown non-file paths fall back to `index.html` (SPA
    /// client-side routing). Content-Type is guessed from the path.
    pub async fn serve(uri: Uri) -> Response {
        let raw = uri.path().trim_start_matches('/');
        let path = if raw.is_empty() { "index.html" } else { raw };
        if let Some(asset) = Assets::get(path) {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            return ([(header::CONTENT_TYPE, mime.as_ref())], asset.data).into_response();
        }
        // Not a real asset → serve the SPA shell so the router in the browser can handle the route.
        match Assets::get("index.html") {
            Some(asset) => {
                ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], asset.data).into_response()
            }
            None => (StatusCode::NOT_FOUND, "UI not embedded").into_response(),
        }
    }
}

async fn healthz() -> &'static str {
    "ok"
}

#[derive(Serialize)]
struct VersionInfo {
    version: &'static str,
}

/// The backend version (public), so the UI can warn on a UI↔API version drift.
async fn version() -> Json<VersionInfo> {
    Json(VersionInfo { version: env!("CARGO_PKG_VERSION") })
}

#[derive(Serialize)]
struct AuthConfig {
    /// Governance is enabled → the UI logs in with username/password (+ SSO) and a session cookie.
    /// When false, the API uses the static bearer (the UI's token gate).
    governance: bool,
    /// OIDC SSO is configured → the UI can show a "Sign in with SSO" button.
    oidc: bool,
}

/// What login options the backend offers (public), so the UI can pick its auth flow at startup.
async fn auth_config(State(state): State<Arc<AppState>>) -> Json<AuthConfig> {
    Json(AuthConfig {
        governance: state.governance.is_some(),
        oidc: state.governance.as_ref().is_some_and(|g| g.oidc.is_some()),
    })
}

// ── Auth ──────────────────────────────────────────────────────────────────────────────────────

/// Bearer-token gate (no-op when no token is configured — dev). Applied as a `route_layer`.
async fn require_bearer(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if let Some(token) = &state.api_token {
        let presented = req.headers().get("authorization").and_then(|h| h.to_str().ok());
        if !check_bearer(presented, token) {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
    }
    next.run(req).await
}

/// Validate an `Authorization` header value against the configured token.
pub(crate) fn check_bearer(header_value: Option<&str>, token: &str) -> bool {
    header_value.and_then(|h| h.strip_prefix("Bearer ")).map(|t| t == token).unwrap_or(false)
}

// ── Ingest (Phase 2) ────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct IngestQuery {
    /// Node identity for the batch (the shipper sets it; never the core).
    node: Option<String>,
}

async fn ingest_events(
    State(state): State<Arc<AppState>>,
    Query(q): Query<IngestQuery>,
    body: String,
) -> (StatusCode, String) {
    let node = q.node.unwrap_or_else(|| "unknown".to_string());
    match state.ingestor.ingest_ndjson(&node, &body).await {
        Ok(n) => {
            // Nudge any connected dashboards to refresh (notify-then-pull) — only if rows landed.
            if n > 0 {
                state.bus.notify(crate::stream::StreamKind::Events);
            }
            (StatusCode::OK, format!("stored {n}"))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Request-capture ingest: store ONE full denied request shipped by a node's request-capture feature.
/// Bearer-gated (same machine credential as `/ingest/events`). The body is a single JSON capture; a
/// re-delivered capture (shipper retry) is absorbed idempotently by the store.
async fn ingest_capture(
    State(state): State<Arc<AppState>>,
    Query(q): Query<IngestQuery>,
    Json(capture): Json<crate::model::CapturedRequest>,
) -> (StatusCode, String) {
    let node = q.node.unwrap_or_else(|| "unknown".to_string());
    match state.store.insert_capture(&node, &capture).await {
        Ok(()) => (StatusCode::OK, "stored".to_string()),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ── Read API (Phase 3) ────────────────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct NodeStatus {
    node: String,
    last_seen: String,
}

#[derive(Serialize)]
struct DecisionVolume {
    decision: String,
    total: i64,
}

#[derive(Serialize)]
struct LatencyStats {
    node: String,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    sample_count: i64,
}

/// Map any store error to a 500 with its message.
fn err500(e: impl std::fmt::Display) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
}

async fn cluster_status(State(s): State<Arc<AppState>>) -> Response {
    match s.store.cluster_status().await {
        Ok(rows) => Json(
            rows.into_iter()
                .map(|(node, ts)| NodeStatus {
                    node,
                    last_seen: ts
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default(),
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => err500(e),
    }
}

async fn decisions_volume(State(s): State<Arc<AppState>>) -> Response {
    match s.store.decision_totals().await {
        Ok(rows) => Json(
            rows.into_iter().map(|(decision, total)| DecisionVolume { decision, total }).collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => err500(e),
    }
}

#[derive(Deserialize)]
struct SeriesQuery {
    window_seconds: Option<i64>,
    bucket_seconds: Option<i64>,
}

#[derive(Serialize)]
struct SeriesPoint {
    t: String,
    decision: String,
    count: i64,
}

/// Validate + clamp the series query params (pure, so the whitelist/cap is unit-testable). Returns
/// `(bucket, window)`: `bucket_seconds` must be whitelisted (rejected otherwise); `window_seconds`
/// is clamped server-side to `[bucket, MAX_SERIES_WINDOW_SECONDS]` so a client cannot ask for an
/// arbitrarily wide (expensive) range.
fn resolve_series_params(
    window_seconds: Option<i64>,
    bucket_seconds: Option<i64>,
) -> std::result::Result<(i64, i64), String> {
    let bucket = bucket_seconds.unwrap_or(300);
    if !ALLOWED_BUCKET_SECONDS.contains(&bucket) {
        return Err(format!("bucket_seconds must be one of {ALLOWED_BUCKET_SECONDS:?}"));
    }
    let window = window_seconds.unwrap_or(3600).clamp(bucket, MAX_SERIES_WINDOW_SECONDS);
    Ok((bucket, window))
}

/// Denied-event counts over time (for the UI chart). `bucket_seconds` must be whitelisted and the
/// window is capped server-side — the aggregation is done in SQL, never by shipping raw events.
async fn events_series(State(s): State<Arc<AppState>>, Query(q): Query<SeriesQuery>) -> Response {
    let (bucket, window) = match resolve_series_params(q.window_seconds, q.bucket_seconds) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let since = time::OffsetDateTime::now_utc() - time::Duration::seconds(window);
    match s.store.events_series(since, bucket).await {
        Ok(rows) => Json(
            rows.into_iter()
                .map(|(t, decision, count)| SeriesPoint {
                    t: t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
                    decision,
                    count,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => err500(e),
    }
}

async fn latency(State(s): State<Arc<AppState>>) -> Response {
    let nodes = match s.store.latency_nodes().await {
        Ok(n) => n,
        Err(e) => return err500(e),
    };
    let mut out = Vec::new();
    for node in nodes {
        let buckets = match s.store.lifetime_latency_buckets(&node).await {
            Ok(b) => b,
            Err(e) => return err500(e),
        };
        let sample_count = buckets.last().map(|b| b.count).unwrap_or(0);
        let q = |p: f64| histogram_quantile(&buckets, p).map(|s| s * 1000.0).unwrap_or(0.0);
        out.push(LatencyStats {
            node,
            p50_ms: q(0.50),
            p95_ms: q(0.95),
            p99_ms: q(0.99),
            sample_count,
        });
    }
    Json(out).into_response()
}

#[derive(Deserialize)]
struct EventQuery {
    rule_id: Option<String>,
    decision: Option<String>,
    client_ip: Option<String>,
    request_id: Option<String>,
    /// RFC3339 lower/upper bound on the event time (inclusive).
    since: Option<String>,
    until: Option<String>,
    limit: Option<i64>,
}

/// Parse an optional RFC3339 query parameter; `Err` is the 400 message naming the parameter.
fn opt_time_param(name: &str, v: Option<&str>) -> Result<Option<time::OffsetDateTime>, String> {
    match v {
        None | Some("") => Ok(None),
        Some(s) => time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            .map(Some)
            .map_err(|_| format!("invalid '{name}' (want RFC3339)")),
    }
}

async fn list_events(State(s): State<Arc<AppState>>, Query(q): Query<EventQuery>) -> Response {
    let bounds = opt_time_param("since", q.since.as_deref())
        .and_then(|since| Ok((since, opt_time_param("until", q.until.as_deref())?)));
    let (since, until) = match bounds {
        Ok(b) => b,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let filter = EventFilter {
        rule_id: q.rule_id,
        decision: q.decision,
        client_ip: q.client_ip,
        request_id: q.request_id,
        since,
        until,
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    match s.store.search_events(&filter, limit).await {
        Ok(events) => Json(events).into_response(),
        Err(e) => err500(e),
    }
}

async fn get_event(State(s): State<Arc<AppState>>, Path(id): Path<i64>) -> Response {
    match s.store.get_event(id).await {
        Ok(Some(ev)) => Json(ev).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no such event").into_response(),
        Err(e) => err500(e),
    }
}

/// The newest event with this `request_id`. Kept for existing clients: the id can repeat (see
/// [`StoredEvent`]), the row cannot.
async fn get_latest_event(State(s): State<Arc<AppState>>, Path(request_id): Path<String>) -> Response {
    match s.store.latest_event(&request_id).await {
        Ok(Some(ev)) => Json(ev).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no such request_id").into_response(),
        Err(e) => err500(e),
    }
}

/// The full captured request of a denied event (request-capture feature).
/// Gated by `ViewCaptures` (raw headers/cookies/body may hold secrets) and the *view* is audited so
/// access to sensitive data is attributable. 404 when no capture was shipped (capture off, evicted from
/// the node ring before the verdict, or a connection-phase denial the module never saw), or when it is
/// not certain which event the capture belongs to.
async fn get_event_capture(
    State(s): State<Arc<AppState>>,
    principal: MaybePrincipal,
    Path(id): Path<i64>,
) -> Response {
    match s.store.get_event(id).await {
        Ok(Some(ev)) => serve_event_capture(&s, &principal, ev).await,
        Ok(None) => (StatusCode::NOT_FOUND, "no such event").into_response(),
        Err(e) => err500(e),
    }
}

/// The capture of the event [`get_latest_event`] returns, for existing clients. An id with no stored
/// event has no event to be confused with: its newest capture is served.
async fn get_latest_event_capture(
    State(s): State<Arc<AppState>>,
    principal: MaybePrincipal,
    Path(request_id): Path<String>,
) -> Response {
    match s.store.latest_event(&request_id).await {
        Ok(Some(ev)) => serve_event_capture(&s, &principal, ev).await,
        Ok(None) => {
            let capture = s.store.latest_capture(&request_id).await;
            serve_capture(&s, &principal, request_id, json!({}), capture).await
        }
        Err(e) => err500(e),
    }
}

async fn serve_event_capture(s: &AppState, principal: &MaybePrincipal, ev: StoredEvent) -> Response {
    let capture = s.store.get_event_capture(ev.id).await;
    let details = json!({ "event": ev.id, "node": ev.event.node });
    serve_capture(s, principal, ev.event.request_id, details, capture).await
}

async fn serve_capture(
    s: &AppState,
    principal: &MaybePrincipal,
    request_id: String,
    details: serde_json::Value,
    capture: crate::error::Result<Option<crate::model::CapturedRequest>>,
) -> Response {
    match capture {
        Ok(Some(cap)) => {
            audit(s, principal.actor(), "capture.view", Some(request_id), details).await;
            Json(cap).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "no capture for this event").into_response(),
        Err(e) => err500(e),
    }
}

#[derive(Deserialize)]
struct AlertQuery {
    limit: Option<i64>,
}

/// Recent fired alerts, newest first (v2).
async fn list_alerts(State(s): State<Arc<AppState>>, Query(q): Query<AlertQuery>) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    match s.store.recent_alerts(limit).await {
        Ok(alerts) => Json(alerts).into_response(),
        Err(e) => err500(e),
    }
}

/// The configured alert rules (so an operator can see what is active).
async fn alert_rules(State(s): State<Arc<AppState>>) -> Response {
    Json(s.alert_rules.clone()).into_response()
}

/// Where an alert's match parameters (and so its events) come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MatchSource {
    /// The snapshot stored when the alert fired (exact).
    Snapshot,
    /// No snapshot (fired before it existed): the configured rule of the same name, which may have
    /// changed since — the events are an approximation.
    CurrentConfig,
    /// No snapshot and no configured rule of that name: the events cannot be resolved.
    Unavailable,
}

/// The match an alert's events are selected with: its snapshot, else the configured rule by name.
fn resolve_match(
    s: &AppState,
    alert: &Alert,
    snapshot: Option<AlertMatch>,
) -> (Option<AlertMatch>, MatchSource) {
    if let Some(m) = snapshot {
        return (Some(m), MatchSource::Snapshot);
    }
    match s.alert_rules.iter().find(|r| r.name == alert.rule_name) {
        Some(r) => (Some(r.matcher()), MatchSource::CurrentConfig),
        None => (None, MatchSource::Unavailable),
    }
}

/// `GET /api/alerts/{id}` — one fired alert, the match its events are selected with and the window.
#[derive(Serialize)]
struct AlertDetail {
    #[serde(flatten)]
    fired: FiredAlert,
    #[serde(rename = "match")]
    matcher: Option<AlertMatch>,
    match_source: MatchSource,
    /// Start of the evaluated window (`fired_at - window_seconds`); the window ends at `fired_at`.
    window_start: Option<String>,
    /// The same selection over the window ending NOW — whether the alert is still ongoing (the
    /// evaluator would fire it again but for the cooldown). `None` when the match is unavailable.
    current: Option<CurrentWindow>,
}

/// The alert's match evaluated over the window ending now.
#[derive(Serialize)]
struct CurrentWindow {
    since: String,
    count: i64,
    /// `count >= threshold` (the alert's own threshold).
    above_threshold: bool,
}

fn rfc3339(ts: time::OffsetDateTime) -> String {
    ts.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

async fn get_alert(State(s): State<Arc<AppState>>, Path(id): Path<i64>) -> Response {
    let (fired, snapshot) = match s.store.get_alert(id).await {
        Ok(Some(found)) => found,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such alert").into_response(),
        Err(e) => return err500(e),
    };
    let (matcher, match_source) = resolve_match(&s, &fired.alert, snapshot);
    let window_start = matcher.as_ref().map(|m| rfc3339(Store::window_start(fired.alert.fired_at, m)));
    let current = match &matcher {
        Some(m) => {
            let now = time::OffsetDateTime::now_utc();
            let since = Store::window_start(now, m);
            match s.store.count_matching_events(m, &fired.alert.group_key, since, now).await {
                Ok(count) => Some(CurrentWindow {
                    since: rfc3339(since),
                    count,
                    above_threshold: count >= fired.alert.threshold,
                }),
                Err(e) => return err500(e),
            }
        }
        None => None,
    };
    Json(AlertDetail { fired, matcher, match_source, window_start, current }).into_response()
}

#[derive(Deserialize)]
struct AlertEventsQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

/// `GET /api/alerts/{id}/events` — one page of the events behind an alert, plus the total.
#[derive(Serialize)]
struct AlertEvents {
    match_source: MatchSource,
    /// Events currently selected (can differ from the alert's `value`: late arrivals, retention).
    total: i64,
    events: Vec<StoredEvent>,
}

/// The denied events that made an alert fire: those in its window matching its (snapshotted) rule
/// and fired group, newest first. Same read permission as `/api/events` — the same rows.
async fn alert_events(
    State(s): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Query(q): Query<AlertEventsQuery>,
) -> Response {
    let (fired, snapshot) = match s.store.get_alert(id).await {
        Ok(Some(found)) => found,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such alert").into_response(),
        Err(e) => return err500(e),
    };
    let (Some(m), match_source) = resolve_match(&s, &fired.alert, snapshot) else {
        return (StatusCode::NOT_FOUND, "the alert's rule is no longer configured; its events cannot be resolved")
            .into_response();
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let offset = q.offset.unwrap_or(0).max(0);
    let total = match s.store.count_alert_events(&fired.alert, &m).await {
        Ok(n) => n,
        Err(e) => return err500(e),
    };
    match s.store.alert_events(&fired.alert, &m, limit, offset).await {
        Ok(events) => Json(AlertEvents { match_source, total, events }).into_response(),
        Err(e) => err500(e),
    }
}

#[derive(Deserialize)]
struct InventoryQuery {
    /// Max DISTINCT raw paths to aggregate (before templating). Defaults sensibly, capped.
    limit: Option<i64>,
}

/// API attack-surface inventory (§4-B pt3 discovery): endpoints observed in enforcement decisions,
/// templated + classified (`documented` / `shadow` / `unclassified`) against the configured spec.
async fn api_inventory(State(s): State<Arc<AppState>>, Query(q): Query<InventoryQuery>) -> Response {
    let limit = q.limit.unwrap_or(5000).clamp(1, 50000);
    match s.store.api_inventory(limit).await {
        Ok(observed) => {
            Json(crate::inventory::build_inventory(observed, s.api_routes.as_ref())).into_response()
        }
        Err(e) => err500(e),
    }
}

/// Drift only: the `shadow` endpoints (undeclared surface being hit). Empty when no spec is
/// configured (nothing to compare against).
async fn api_inventory_drift(
    State(s): State<Arc<AppState>>,
    Query(q): Query<InventoryQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(5000).clamp(1, 50000);
    match s.store.api_inventory(limit).await {
        Ok(observed) => {
            let drift: Vec<_> = crate::inventory::build_inventory(observed, s.api_routes.as_ref())
                .into_iter()
                .filter(|e| e.classification == crate::inventory::Classification::Shadow)
                .collect();
            Json(drift).into_response()
        }
        Err(e) => err500(e),
    }
}

/// Live change stream (SSE). Emits one event per change notice (`event: events` / `event: alerts`),
/// so a connected dashboard re-fetches the affected view the moment it changes — no polling latency.
/// Gated by the same auth as the rest of the read API (this route is mounted inside it). A lagged
/// client silently drops notices (its periodic poll resyncs); keep-alive comments hold the
/// connection open through idle periods and proxies. A first comment is sent at once: it tells the
/// dashboard that the subscription is in place and that no proxy holds the stream back.
async fn event_stream(
    State(s): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let notices = BroadcastStream::new(s.bus.subscribe()).filter_map(|res| match res {
        Ok(kind) => Some(Ok(SseEvent::default().event(kind.as_str()).data("1"))),
        Err(_lagged) => None,
    });
    let connected = tokio_stream::once(Ok(SseEvent::default().comment("connected")));
    Sse::new(connected.chain(notices)).keep_alive(KeepAlive::default())
}

#[derive(Serialize)]
struct SiemStreamStatus {
    destination: String,
    stream: String,
    cursor: i64,
    head: i64,
    /// `head - cursor` — the export backlog for this (destination, stream). The key operational signal.
    lag: i64,
    last_delivered: u64,
    last_success_at: Option<String>,
    last_error: Option<String>,
    last_error_at: Option<String>,
}

#[derive(Serialize)]
struct SiemStatusResponse {
    enabled: bool,
    streams: Vec<SiemStreamStatus>,
}

fn opt_rfc3339(ts: Option<time::OffsetDateTime>) -> Option<String> {
    ts.map(|t| t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default())
}

/// The SIEM forwarder status (§9): per (destination, stream) cursor + head + lag + last success/error.
/// The auth headers are never exposed. `{enabled:false}` when SIEM export is off.
async fn siem_status(State(s): State<Arc<AppState>>) -> Response {
    let Some((config, status)) = &s.siem else {
        return Json(SiemStatusResponse { enabled: false, streams: Vec::new() }).into_response();
    };
    let mut out = Vec::new();
    for dest in &config.destinations {
        for &stream in &dest.streams {
            let cursor = s.store.siem_get_cursor(&dest.name, stream.as_str()).await.unwrap_or(0);
            let head = crate::siem_forward::stream_head(&s.store, stream).await.unwrap_or(cursor);
            let live = status.lock().unwrap().get(&(dest.name.clone(), stream.as_str().to_string())).cloned();
            out.push(SiemStreamStatus {
                destination: dest.name.clone(),
                stream: stream.as_str().to_string(),
                cursor,
                head,
                lag: (head - cursor).max(0),
                last_delivered: live.as_ref().map(|l| l.last_delivered).unwrap_or(0),
                last_success_at: opt_rfc3339(live.as_ref().and_then(|l| l.last_success_at)),
                last_error: live.as_ref().and_then(|l| l.last_error.clone()),
                last_error_at: opt_rfc3339(live.as_ref().and_then(|l| l.last_error_at)),
            });
        }
    }
    Json(SiemStatusResponse { enabled: true, streams: out }).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_check() {
        assert!(check_bearer(Some("Bearer s3cret"), "s3cret"));
        assert!(!check_bearer(Some("Bearer wrong"), "s3cret"));
        assert!(!check_bearer(Some("s3cret"), "s3cret")); // missing scheme
        assert!(!check_bearer(None, "s3cret"));
    }

    #[test]
    fn series_params_defaults() {
        // No params → default 5-min bucket, 1-hour window.
        assert_eq!(resolve_series_params(None, None).unwrap(), (300, 3600));
    }

    #[test]
    fn series_params_reject_non_whitelisted_bucket() {
        // A bucket outside the whitelist is refused (not silently coerced).
        assert!(resolve_series_params(Some(3600), Some(45)).is_err());
        for b in ALLOWED_BUCKET_SECONDS {
            assert!(resolve_series_params(Some(3600), Some(b)).is_ok());
        }
    }

    #[test]
    fn series_params_window_capped() {
        // A window past the hard cap is clamped down server-side (not trusted from the client).
        let (bucket, window) =
            resolve_series_params(Some(MAX_SERIES_WINDOW_SECONDS * 10), Some(3600)).unwrap();
        assert_eq!(bucket, 3600);
        assert_eq!(window, MAX_SERIES_WINDOW_SECONDS);
    }

    #[test]
    fn series_params_window_floored_at_bucket() {
        // A window narrower than the bucket is clamped up to the bucket (empty range otherwise).
        let (_, window) = resolve_series_params(Some(10), Some(3600)).unwrap();
        assert_eq!(window, 3600);
    }
}
