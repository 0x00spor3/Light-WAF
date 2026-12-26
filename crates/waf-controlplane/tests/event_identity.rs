// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Every event has its own address. Nodes older than 1.0.12 number their requests from 0, so a
//! `request_id` repeats across nodes and after each restart: an event, and the captured request shown
//! with it, are opened by row (`/api/events/rows/{id}`), and a capture that could belong to another
//! request is not shown at all.
//!
//! Env-gated on `WAF_CP_DATABASE_URL` (skipped when unset).

use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use waf_controlplane::{app, AppState, Ingestor, Store};

const TOKEN: &str = "event-identity-token";

struct Cp {
    base: String,
    client: reqwest::Client,
}

/// A control plane on the test database, or `None` when there is none.
async fn control_plane() -> Option<Cp> {
    let Ok(url) = std::env::var("WAF_CP_DATABASE_URL") else {
        eprintln!("skipping: WAF_CP_DATABASE_URL not set");
        return None;
    };
    #[allow(deprecated)] // rustls 0.23.48: ring has no post-quantum kx; tracked in #137
    let _ = rustls::crypto::ring::default_provider().install_default();
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");
    let state = Arc::new(AppState {
        ingestor: Ingestor::new(store.clone()),
        store,
        alert_rules: vec![],
        ui_dir: None,
        api_token: Some(TOKEN.into()),
        governance: None,
        siem: None,
        bus: waf_controlplane::EventBus::new(),
        api_routes: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app(state)).await;
    });
    Some(Cp { base: format!("http://{addr}"), client: reqwest::Client::new() })
}

/// An id no other test or earlier run on the same database has used.
fn unique(name: &str) -> String {
    format!("{name}-{}", OffsetDateTime::now_utc().unix_timestamp_nanos())
}

fn log_lines(request_id: &str, path: &str, at: OffsetDateTime) -> [String; 2] {
    let timestamp = at.format(&Rfc3339).unwrap();
    [
        json!({"timestamp": timestamp, "fields": {"message": "→ request", "request_id": request_id,
               "method": "GET", "path": path, "client_ip": "203.0.113.7"}})
        .to_string(),
        json!({"timestamp": timestamp, "fields": {"message": "request blocked", "request_id": request_id,
               "rule_id": "sqli-union-select", "score": 6, "score_contributions": "[]"}})
        .to_string(),
    ]
}

impl Cp {
    async fn ship_log(&self, node: &str, body: String) {
        let url = format!("{}/ingest/events?node={node}", self.base);
        let resp = self.client.post(url).bearer_auth(TOKEN).body(body).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    async fn event(&self, node: &str, request_id: &str, path: &str, at: OffsetDateTime) {
        self.ship_log(node, log_lines(request_id, path, at).join("\n")).await;
    }

    /// `node: None` is what the shipper of `waf-capture` really sends. `at: None` is a node older than
    /// 1.0.12, whose captures do not say when the request arrived.
    async fn capture(&self, node: Option<&str>, request_id: &str, path: &str, at: Option<OffsetDateTime>) {
        let mut body = json!({
            "request_id": request_id, "method": "GET", "path": path, "query": null, "http_version": "HTTP/1.1",
            "headers": [], "cookies": [], "body_size": path.len(), "body_truncated": false, "redacted": [],
            "body_b64": base64::engine::general_purpose::STANDARD.encode(path),
        });
        if let Some(at) = at {
            body["requested_at_unix_ms"] = json!((at.unix_timestamp_nanos() / 1_000_000) as i64);
        }
        let query = node.map(|n| format!("?node={n}")).unwrap_or_default();
        let url = format!("{}/ingest/captures{query}", self.base);
        let resp = self.client.post(url).bearer_auth(TOKEN).json(&body).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let resp = self.client.get(format!("{}{path}", self.base)).bearer_auth(TOKEN).send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    /// The listed events with this request id, newest first.
    async fn rows(&self, request_id: &str) -> Vec<Value> {
        let (status, body) = self.get(&format!("/api/events?request_id={request_id}")).await;
        assert_eq!(status, 200, "{body}");
        let rows = body.as_array().unwrap().clone();
        assert!(rows.iter().all(|r| r["request_id"] == request_id), "only this request id: {body}");
        rows
    }

    /// The path of the capture shown for a listed event, or `None` when none is shown.
    async fn captured_path(&self, row: &Value) -> Option<String> {
        let id = row["id"].as_i64().expect("a listed event has its row id");
        match self.get(&format!("/api/events/rows/{id}/capture")).await {
            (200, body) => Some(body["path"].as_str().unwrap().to_string()),
            (404, _) => None,
            (status, body) => panic!("unexpected {status}: {body}"),
        }
    }
}

#[tokio::test]
async fn same_request_id_on_two_nodes_opens_each_event_and_its_capture_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let rid = unique("two-nodes");
    let now = OffsetDateTime::now_utc();
    cp.event("edge-1", &rid, "/on-edge-1", now - Duration::seconds(2)).await;
    cp.event("edge-2", &rid, "/on-edge-2", now).await;
    cp.capture(Some("edge-1"), &rid, "/on-edge-1", None).await;
    cp.capture(Some("edge-2"), &rid, "/on-edge-2", None).await;

    let rows = cp.rows(&rid).await;
    let nodes: Vec<&str> = rows.iter().map(|r| r["node"].as_str().unwrap()).collect();
    assert_eq!(nodes, ["edge-2", "edge-1"], "both events are listed, newest first");
    for row in &rows {
        let (status, event) = cp.get(&format!("/api/events/rows/{}", row["id"])).await;
        assert_eq!(status, 200, "{event}");
        assert_eq!(&event, row, "the address opens the event that was listed");
        let path = format!("/on-{}", row["node"].as_str().unwrap());
        assert_eq!(event["path"], path.as_str());
        assert_eq!(cp.captured_path(row).await, Some(path), "and its own capture");
    }

    // The address by request id still works: the newest event, and the capture of that same event.
    let (status, newest) = cp.get(&format!("/api/events/{rid}")).await;
    assert_eq!((status, &newest["path"]), (200, &json!("/on-edge-2")));
    let (status, capture) = cp.get(&format!("/api/events/{rid}/capture")).await;
    assert_eq!((status, &capture["path"]), (200, &json!("/on-edge-2")));
}

#[tokio::test]
async fn an_id_reused_after_a_restart_keeps_both_captures_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let rid = unique("restart");
    let now = OffsetDateTime::now_utc();
    for (path, at) in [("/before", now - Duration::hours(3)), ("/after", now)] {
        cp.event("edge-1", &rid, path, at).await;
        cp.capture(None, &rid, path, Some(at)).await;
    }
    let rows = cp.rows(&rid).await;
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(cp.captured_path(row).await.as_deref(), row["path"].as_str());
    }
}

#[tokio::test]
async fn a_capture_without_a_node_is_matched_by_id_and_time_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let now = OffsetDateTime::now_utc();
    let hour_ago = now - Duration::hours(1);

    // The capture's own time counts, not its arrival: a node with a wrong clock, or a slow shipper.
    let rid = unique("late");
    cp.event("edge-1", &rid, "/late", hour_ago).await;
    cp.capture(None, &rid, "/late", Some(hour_ago)).await;
    assert_eq!(cp.captured_path(&cp.rows(&rid).await[0]).await.as_deref(), Some("/late"));

    // An older node does not send it: the arrival stands in.
    let rid = unique("old-node");
    cp.event("edge-1", &rid, "/old-node", now).await;
    cp.capture(None, &rid, "/old-node", None).await;
    assert_eq!(cp.captured_path(&cp.rows(&rid).await[0]).await.as_deref(), Some("/old-node"));

    // Same id, another time: another request.
    for at in [None, Some(now)] {
        let rid = unique("other-time");
        cp.event("edge-1", &rid, "/an-hour-ago", hour_ago).await;
        cp.capture(None, &rid, "/now", at).await;
        assert_eq!(cp.captured_path(&cp.rows(&rid).await[0]).await, None);
    }

    // Same id, another node.
    let rid = unique("other-node");
    cp.event("edge-1", &rid, "/on-edge-1", now).await;
    cp.capture(Some("edge-2"), &rid, "/on-edge-2", None).await;
    assert_eq!(cp.captured_path(&cp.rows(&rid).await[0]).await, None);
}

#[tokio::test]
async fn a_capture_that_fits_two_events_is_not_shown_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let now = OffsetDateTime::now_utc();
    let earlier = now - Duration::seconds(3);

    // Two nodes, and two WAFs that share a node name (two pods on one Kubernetes node). Same method and
    // path, so nothing tells the two requests apart.
    for (first, second, capture_node) in [("edge-1", "edge-2", None), ("edge-1", "edge-1", Some("edge-1"))] {
        let rid = unique("ambiguous");
        cp.event(first, &rid, "/login", earlier).await;
        cp.event(second, &rid, "/login", now).await;
        cp.capture(capture_node, &rid, "/login", None).await;
        let rows = cp.rows(&rid).await;
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(cp.captured_path(row).await, None, "{first}/{second}");
        }
        assert_eq!(cp.get(&format!("/api/events/{rid}/capture")).await.0, 404);
    }

    // The same log line delivered twice is one request, not two.
    let rid = unique("redelivered");
    cp.event("edge-1", &rid, "/once", now).await;
    cp.event("edge-1", &rid, "/once", now).await;
    cp.capture(None, &rid, "/once", None).await;
    for row in &cp.rows(&rid).await {
        assert_eq!(cp.captured_path(row).await.as_deref(), Some("/once"));
    }
}

/// The ambiguity can only be seen when both events are stored, and a log line can be late or lost: the
/// request itself must match too.
#[tokio::test]
async fn a_capture_of_another_request_is_not_shown_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let now = OffsetDateTime::now_utc();

    // The event of the captured request never arrived.
    for (path, captured) in [("/on-edge-1", "/on-edge-2"), ("/search?q=1", "/search")] {
        let rid = unique("lost-event");
        cp.event("edge-1", &rid, path, now).await;
        cp.capture(None, &rid, captured, None).await;
        assert_eq!(cp.captured_path(&cp.rows(&rid).await[0]).await, None, "{path} is not {captured}");
        assert_eq!(cp.get(&format!("/api/events/{rid}/capture")).await.0, 404);
    }

    // An event that does not say what was requested (denied before inspection, or its first log line was
    // lost): nothing to compare. An older node's id proves nothing; a current one's is unique.
    for (at, shown) in [(None, None), (Some(now), Some("/somewhere"))] {
        let rid = unique("no-request-line");
        cp.ship_log("edge-1", log_lines(&rid, "", now)[1].clone()).await;
        cp.capture(None, &rid, "/somewhere", at).await;
        assert_eq!(cp.captured_path(&cp.rows(&rid).await[0]).await.as_deref(), shown);
    }

    // With both events there, the request tells which one a capture without a node belongs to.
    let rid = unique("told-apart");
    cp.event("edge-1", &rid, "/on-edge-1", now - Duration::seconds(3)).await;
    cp.event("edge-2", &rid, "/on-edge-2", now).await;
    cp.capture(None, &rid, "/on-edge-1", None).await;
    let rows = cp.rows(&rid).await;
    assert_eq!(cp.captured_path(&rows[0]).await, None);
    assert_eq!(cp.captured_path(&rows[1]).await.as_deref(), Some("/on-edge-1"));
}

#[tokio::test]
async fn an_event_without_a_node_finds_its_capture_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let now = OffsetDateTime::now_utc();
    let rid = unique("event-without-node");
    // What `/ingest/events` stores when the shipper sends no `?node=`.
    cp.event("unknown", &rid, "/here", now).await;
    cp.capture(Some("edge-1"), &rid, "/here", None).await;
    assert_eq!(cp.captured_path(&cp.rows(&rid).await[0]).await.as_deref(), Some("/here"));
    assert_eq!(cp.get(&format!("/api/events/{rid}/capture")).await.0, 200);

    // It is also a possible owner of a capture that fits another event.
    cp.event("edge-1", &rid, "/here", now - Duration::seconds(3)).await;
    for row in &cp.rows(&rid).await {
        assert_eq!(cp.captured_path(row).await, None);
    }
}

/// A log line can be delivered twice, and the second copy does not find the `→ request` line any more.
#[tokio::test]
async fn an_id_opens_the_complete_copy_of_an_event_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let now = OffsetDateTime::now_utc();
    let [request, blocked] = log_lines("RID", "/complete", now);
    for complete_first in [true, false] {
        let rid = unique("copies");
        let whole = format!("{request}\n{blocked}").replace("RID", &rid);
        let half = blocked.replace("RID", &rid);
        let (first, second) = if complete_first { (whole, half) } else { (half, whole) };
        cp.ship_log("edge-1", first).await;
        cp.ship_log("edge-1", second).await;
        assert_eq!(cp.rows(&rid).await.len(), 2);
        let (status, event) = cp.get(&format!("/api/events/{rid}")).await;
        assert_eq!((status, &event["path"]), (200, &json!("/complete")), "complete first: {complete_first}");
    }
}

#[tokio::test]
async fn an_unknown_row_is_not_found_env_gated() {
    let Some(cp) = control_plane().await else { return };
    let not_found = (404, Value::String("no such event".into()));
    assert_eq!(cp.get("/api/events/rows/9000000000000000000").await, not_found);
    assert_eq!(cp.get("/api/events/rows/9000000000000000000/capture").await, not_found);
}
