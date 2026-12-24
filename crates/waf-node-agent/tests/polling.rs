// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! What the agent writes and what it reports, poll after poll, against a stand-in control plane. No
//! database: `e2e.rs` covers the real control plane and a real WAF.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use waf_node_agent::{poll_once, AgentClient, AgentConfig, AgentState, PollOutcome};

const RULE_A: &str = r#"SecRule ARGS "@rx aaa" "id:1,phase:2,severity:CRITICAL,block""#;
const RULE_B: &str = r#"SecRule ARGS "@rx bbb" "id:2,phase:2,severity:CRITICAL,block""#;

/// The current version and every report received.
#[derive(Default)]
struct ControlPlane {
    current: Option<(i64, String)>,
    reports: Vec<Value>,
}

struct Bench {
    cp: Arc<Mutex<ControlPlane>>,
    client: AgentClient,
    config: AgentConfig,
    state: AgentState,
    dir: PathBuf,
}

impl Bench {
    async fn new(name: &str) -> Self {
        #[allow(deprecated)] // rustls 0.23.48: ring has no post-quantum kx; tracked in #137
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cp = Arc::new(Mutex::new(ControlPlane::default()));
        let app = Router::new()
            .route(
                "/api/rules/current",
                get(|State(cp): State<Arc<Mutex<ControlPlane>>>| async move {
                    let (version, content) = cp.lock().unwrap().current.clone().unzip();
                    Json(json!({ "version": version, "content": content }))
                }),
            )
            .route(
                "/api/rules/status",
                post(|State(cp): State<Arc<Mutex<ControlPlane>>>, Json(report): Json<Value>| async move {
                    cp.lock().unwrap().reports.push(report);
                }),
            )
            .with_state(cp.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let dir = std::env::temp_dir().join(format!("waf-agent-polling-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = AgentConfig {
            control_plane_url: url.clone(),
            token: None,
            node_name: "edge-1".to_string(),
            managed_file: dir.join("managed.conf").to_string_lossy().into_owned(),
            reload_command: String::new(), // the tests pass their own reload
            poll_interval_seconds: 7,
        };
        Self { cp, client: AgentClient::new(url, None), config, state: AgentState::default(), dir }
    }

    fn publish(&self, version: i64, content: &str) {
        self.cp.lock().unwrap().current = Some((version, content.to_string()));
    }

    /// One poll with a reload that gives `result`: the outcome, and the report it ended with.
    async fn poll(&mut self, result: Result<(), String>) -> (PollOutcome, Value) {
        let before = self.cp.lock().unwrap().reports.len();
        let outcome = poll_once(&self.client, &self.config, &mut self.state, || async { result }).await;
        let reports = self.cp.lock().unwrap().reports[before..].to_vec();
        assert_eq!(reports.len(), 1, "every poll reports exactly once; got {reports:?}");
        (outcome, reports[0].clone())
    }

    fn file(&self) -> String {
        std::fs::read_to_string(&self.config.managed_file).unwrap()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn report(version: Option<i64>, status: &str, detail: &str) -> Value {
    json!({ "node": "edge-1", "version": version, "status": status, "detail": detail, "poll_interval_seconds": 7 })
}

#[tokio::test]
async fn refuses_text_that_does_not_do_what_it_says() {
    let mut b = Bench::new("refuses").await;
    b.publish(1, RULE_A);
    assert_eq!(b.poll(Ok(())).await.0, PollOutcome::Applied(1));

    for (text, expected) in [
        ("this is not a rule".to_string(), "line 1: unknown directive \"this\""),
        (format!("{RULE_A}\nSecRul ARGS \"@rx x\" \"id:3\""), "line 2: unknown directive \"SecRul\""),
        (format!("{RULE_A}\n{RULE_A}"), "line 2: rule id 1 is already used on line 1"),
        (format!("{RULE_A}\nSecRule ARGS \"@rx x\" \"id:3,allow\""), "line 2: \"allow\" does not let a request through"),
        (format!("{RULE_A}\nSecRule ARGS \"@rx x\" \"id:3,severity:CRITCAL\""), "line 2: unknown severity \"CRITCAL\""),
        (format!("{RULE_A}\nSecRule ARGS \"@rx x\" \"id:3,chain\""), "line 2: \"chain\" is not followed"),
        ("# all rules gone".to_string(), "no rules in this version"),
    ] {
        b.publish(2, &text);
        let (outcome, sent) = b.poll(Err("the WAF must not be reloaded".into())).await;
        assert!(matches!(outcome, PollOutcome::Rejected { version: 2, .. }), "{text}\n→ {outcome:?}");
        assert_eq!((&sent["status"], &sent["version"]), (&json!("rejected"), &json!(1)), "{text}\n→ {sent}");
        assert!(sent["detail"].as_str().unwrap().starts_with(&format!("v2: {expected}")), "{text}\n→ {sent}");
        assert_eq!(b.file(), RULE_A, "the managed file must not change: {text}");
    }
}

#[tokio::test]
async fn going_back_from_a_rejected_version_reports_the_live_one() {
    let mut b = Bench::new("back").await;
    b.publish(3, RULE_A);
    b.poll(Ok(())).await;
    b.publish(4, "this is not a rule");
    assert_eq!(b.poll(Ok(())).await.1["status"], "rejected");

    b.publish(3, RULE_A);
    assert_eq!(b.poll(Err("nothing to reload".into())).await, (PollOutcome::Unchanged, report(Some(3), "applied", "")));
}

#[tokio::test]
async fn reports_on_every_poll_even_when_nothing_changes() {
    let mut b = Bench::new("heartbeat").await;
    let waiting = report(None, "waiting", "no version published yet");
    assert_eq!(b.poll(Ok(())).await, (PollOutcome::Unchanged, waiting));

    // The warnings are part of every report, or they would last one poll.
    b.publish(1, &format!("{RULE_A}\nSecMarker END"));
    let applied = report(Some(1), "applied", "line 2: SecMarker has no effect");
    assert_eq!(b.poll(Ok(())).await, (PollOutcome::Applied(1), applied.clone()));
    assert_eq!(b.poll(Err("nothing to reload".into())).await, (PollOutcome::Unchanged, applied));

    b.publish(2, RULE_B);
    assert_eq!(b.poll(Ok(())).await.1, report(Some(2), "applied", ""), "old warnings must not stay");
}

#[tokio::test]
async fn going_back_after_a_failed_reload_restores_the_file() {
    let mut b = Bench::new("reload").await;
    b.publish(1, RULE_A);
    b.poll(Ok(())).await;

    // Version 2 is on disk but the WAF was not reloaded: still on 1, and tried again at the next poll.
    b.publish(2, RULE_B);
    for _ in 0..2 {
        let (outcome, sent) = b.poll(Err("no such process".into())).await;
        assert_eq!(outcome, PollOutcome::Error("reload: no such process".into()));
        assert_eq!(sent, report(Some(1), "error", "reload: no such process"));
        assert_eq!(b.file(), RULE_B);
    }

    // Back to 1: reporting it as applied is true only once the file holds it again.
    b.publish(1, RULE_A);
    assert_eq!(b.poll(Ok(())).await, (PollOutcome::Applied(1), report(Some(1), "applied", "")));
    assert_eq!(b.file(), RULE_A);
}

/// The clock is paused: it jumps to the request timeout as soon as nothing else can happen.
#[tokio::test(start_paused = true)]
async fn a_control_plane_that_never_answers_does_not_stop_the_polling() {
    let mut b = Bench::new("hang").await;
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = AgentClient::new(format!("http://{}", silent.local_addr().unwrap()), None);
    let polled = poll_once(&client, &b.config, &mut b.state, || async { Ok(()) });
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(120), polled).await.expect("the poll must end");
    assert!(matches!(outcome, PollOutcome::Error(_)), "{outcome:?}");
}
