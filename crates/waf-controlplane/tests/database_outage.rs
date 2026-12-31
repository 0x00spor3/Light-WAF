// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! How long the control plane waits for its database: briefly while it runs, so that the caller gets an
//! error before giving up (the dashboard waits 30 s), but patiently at start, when both may be starting.
//!
//! Env-gated on `WAF_CP_DATABASE_URL` (skipped when unset). The database is reached through a TCP proxy
//! that can be absent.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use waf_controlplane::Store;

/// Split `postgres://user:pw@host:port/db` into its server and the same URL through `proxy`.
fn through(url: &str, proxy: SocketAddr) -> (String, String) {
    let (before, rest) = url.split_once('@').expect("credentials in the URL");
    let (server, db) = rest.split_once('/').expect("a database in the URL");
    let server = if server.contains(':') { server.to_string() } else { format!("{server}:5432") };
    (server, format!("{before}@{proxy}/{db}"))
}

/// Forward connections until aborted; that also closes the open ones.
fn forward(listener: TcpListener, server: String) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut open = JoinSet::new();
        while let Ok((mut client, _)) = listener.accept().await {
            let server = server.clone();
            open.spawn(async move {
                if let Ok(mut upstream) = TcpStream::connect(server).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    })
}

#[tokio::test]
async fn a_lost_database_is_reported_before_the_caller_gives_up_env_gated() {
    let Ok(url) = std::env::var("WAF_CP_DATABASE_URL") else {
        eprintln!("skipping: WAF_CP_DATABASE_URL not set");
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (server, proxied) = through(&url, listener.local_addr().unwrap());
    let proxy = forward(listener, server);
    let store = Store::connect(&proxied).await.expect("connect");
    store.migrate().await.expect("migrate");
    store.cluster_status().await.expect("the database answers");

    proxy.abort();
    let _ = proxy.await;
    let since = Instant::now();
    assert!(store.cluster_status().await.is_err());
    assert!(since.elapsed() < Duration::from_secs(10), "took {:?}", since.elapsed());
}

#[tokio::test]
async fn the_start_waits_for_a_database_that_is_starting_too_env_gated() {
    let Ok(url) = std::env::var("WAF_CP_DATABASE_URL") else {
        eprintln!("skipping: WAF_CP_DATABASE_URL not set");
        return;
    };
    // Reserve a port, and leave it closed for longer than a running control plane would wait.
    let addr = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let (server, proxied) = through(&url, addr);
    let connecting = tokio::spawn(async move { Store::connect(&proxied).await });
    tokio::time::sleep(Duration::from_secs(8)).await;
    let proxy = forward(TcpListener::bind(addr).await.unwrap(), server);
    let store = connecting.await.unwrap().expect("connected once the database was there");
    store.migrate().await.expect("migrate");
    proxy.abort();
}
