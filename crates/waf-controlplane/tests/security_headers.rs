// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Every answer of the control plane carries the security headers, whoever produced it: a handler, the
//! auth layer, the files of the dashboard or the fallback for its routes. API answers are never cached:
//! a cache in between would hand out old data as fresh.
//!
//! Env-gated on `WAF_CP_DATABASE_URL` (skipped when unset).

use std::sync::Arc;

use waf_controlplane::{app, AppState, EventBus, Ingestor, Store};

const TOKEN: &str = "headers-token";

#[tokio::test]
async fn every_answer_has_the_security_headers_env_gated() {
    let Ok(url) = std::env::var("WAF_CP_DATABASE_URL") else {
        eprintln!("skipping: WAF_CP_DATABASE_URL not set");
        return;
    };
    #[allow(deprecated)] // rustls 0.23.48: ring has no post-quantum kx; tracked in #137
    let _ = rustls::crypto::ring::default_provider().install_default();
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");

    let ui = std::env::temp_dir().join(format!("waf-cp-headers-{}", std::process::id()));
    std::fs::create_dir_all(&ui).unwrap();
    std::fs::write(ui.join("index.html"), "<!doctype html>").unwrap();
    let state = Arc::new(AppState {
        ingestor: Ingestor::new(store.clone()),
        store,
        alert_rules: vec![],
        ui_dir: Some(ui.to_string_lossy().into_owned()),
        api_token: Some(TOKEN.into()),
        governance: None,
        siem: None,
        bus: EventBus::new(),
        api_routes: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app(state)).await;
    });

    let client = reqwest::Client::new();
    for (path, token, status) in [
        ("/", None, 200),
        ("/events/42", None, 200), // a route of the dashboard: the fallback answers
        ("/healthz", None, 200),
        ("/api/version", None, 200),
        ("/api/alerts", None, 401), // answered by the auth layer
        ("/api/alerts", Some(TOKEN), 200),
        ("/api/alerts/999999999", Some(TOKEN), 404),
        ("/api/stream", Some(TOKEN), 200),
    ] {
        let mut request = client.get(format!("{base}{path}"));
        if let Some(t) = token {
            request = request.bearer_auth(t);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status().as_u16(), status, "{path}");
        let header = |name: &str| response.headers().get(name).map(|v| v.to_str().unwrap()).unwrap_or("");

        let policy: Vec<&str> = header("content-security-policy").split("; ").collect();
        for directive in ["default-src 'none'", "script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"] {
            assert!(policy.contains(&directive), "{path}: {directive} missing from {policy:?}");
        }
        assert!(!policy.iter().any(|d| d.contains("unsafe")), "{path}: {policy:?}");
        assert_eq!(header("x-content-type-options"), "nosniff", "{path}");
        assert_eq!(header("x-frame-options"), "DENY", "{path}");
        assert_eq!(header("referrer-policy"), "no-referrer", "{path}");
        let cache = if path.starts_with("/api/") { "no-store" } else { "" };
        assert_eq!(header("cache-control"), cache, "{path}");
    }
    std::fs::remove_dir_all(&ui).unwrap();
}
