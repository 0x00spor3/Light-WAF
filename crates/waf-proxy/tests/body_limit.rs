// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The request body is read up to `max_body_size` and no further (FIX-RUNTIME 0.1.1).
//!
//! Before, the proxy collected the whole body and only then compared it with the limit, so one
//! request could make it buffer whatever the client sent. These tests stream a body far over the
//! limit from a raw socket and count how much of it the proxy accepted before answering: with the
//! cap that is the limit plus the socket buffers; reading it whole takes all of it.

use std::convert::Infallible;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use waf_core::{Config, FailMode};
use waf_proxy::Proxy;

const LIMIT: usize = 64 * 1024;
const SENT: usize = 64 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

/// A backend that answers `len:<bytes of the request body>`.
async fn start_length_backend() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|req: Request<Incoming>| async move {
                            let len = req.into_body().collect().await.map(|c| c.to_bytes().len()).unwrap_or(0);
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!("len:{len}")))))
                        }),
                    )
                    .await
                    .ok();
            });
        }
    });
    addr
}

async fn start_proxy(policy: FailMode) -> std::net::SocketAddr {
    let backend = start_length_backend().await;
    let mut cfg = Config::default();
    cfg.proxy.listen = "127.0.0.1:0".parse().unwrap();
    cfg.proxy.backend = format!("http://{backend}");
    cfg.limits.max_body_size = LIMIT;
    cfg.resilience.on_parser_limit = policy;
    let proxy = Proxy::bind(&cfg).await.unwrap();
    let addr = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());
    addr
}

/// Send `head`, then up to `total` body bytes in chunked encoding (or raw, when `chunked` is
/// false), while reading the answer. Returns the status line and how many body bytes the proxy
/// took before the writes stopped going through.
async fn stream_body(addr: std::net::SocketAddr, head: String, total: usize, chunked: bool) -> (String, usize) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = stream.into_split();
    let writer = tokio::spawn(async move {
        let mut sent = 0usize;
        if wr.write_all(head.as_bytes()).await.is_err() {
            return (0, wr);
        }
        let chunk = vec![b'a'; CHUNK];
        let frame = [format!("{CHUNK:x}\r\n").into_bytes(), chunk.clone(), b"\r\n".to_vec()].concat();
        while sent < total {
            let data = if chunked { &frame[..] } else { &chunk[..] };
            // A write that cannot complete means the proxy stopped reading.
            match tokio::time::timeout(Duration::from_secs(2), wr.write_all(data)).await {
                Ok(Ok(())) => sent += CHUNK,
                _ => return (sent, wr),
            }
        }
        if chunked {
            let _ = wr.write_all(b"0\r\n\r\n").await;
        }
        // Kept open until the answer is read: a half-closed socket ends the exchange.
        (sent, wr)
    });
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    answer.extend_from_slice(&buf[..n]);
                    if answer.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(read.is_ok(), "no answer from the proxy");
    let (sent, wr) = writer.await.unwrap();
    drop(wr);
    let text = String::from_utf8_lossy(&answer).to_string();
    (text.lines().next().unwrap_or("").to_string(), sent)
}

fn post(addr: std::net::SocketAddr, framing: &str) -> String {
    format!("POST /upload HTTP/1.1\r\nhost: {addr}\r\ncontent-type: text/plain\r\n{framing}\r\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunked_body_over_the_limit_is_refused_without_being_read() {
    let addr = start_proxy(FailMode::FailClosed).await;
    let (status, sent) = stream_body(addr, post(addr, "transfer-encoding: chunked\r\n"), SENT, true).await;
    assert!(status.contains(" 400 "), "status: {status:?}");
    // The limit plus what the sockets buffer on the way; never the 64 MiB sent.
    assert!(sent < 16 * 1024 * 1024, "the proxy took {sent} bytes of a body over a {LIMIT}-byte limit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declared_length_over_the_limit_is_refused_before_reading() {
    let addr = start_proxy(FailMode::FailClosed).await;
    let head = post(addr, &format!("content-length: {SENT}\r\n"));
    let (status, sent) = stream_body(addr, head, SENT, false).await;
    assert!(status.contains(" 400 "), "status: {status:?}");
    assert!(sent < 16 * 1024 * 1024, "the proxy took {sent} bytes of a body over a {LIMIT}-byte limit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_of_exactly_the_limit_is_forwarded() {
    let addr = start_proxy(FailMode::FailClosed).await;
    let head = post(addr, &format!("content-length: {LIMIT}\r\n"));
    let (status, sent) = stream_body(addr, head, LIMIT, false).await;
    assert!(status.contains(" 200 "), "status: {status:?}");
    assert_eq!(sent, LIMIT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_open_streams_an_oversized_body_to_the_backend() {
    // `on_parser_limit = "fail_open"` forwarded an oversized body uninspected before; it still
    // does, streamed instead of buffered.
    let addr = start_proxy(FailMode::FailOpen).await;
    let total = 4 * 1024 * 1024;
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = stream.into_split();
    let head = post(addr, "transfer-encoding: chunked\r\nconnection: close\r\n");
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await.unwrap();
        let chunk = vec![b'a'; CHUNK];
        for _ in 0..total / CHUNK {
            wr.write_all(format!("{CHUNK:x}\r\n").as_bytes()).await.unwrap();
            wr.write_all(&chunk).await.unwrap();
            wr.write_all(b"\r\n").await.unwrap();
        }
        wr.write_all(b"0\r\n\r\n").await.unwrap();
        wr
    });
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), rd.read_to_end(&mut answer)).await.unwrap().unwrap();
    drop(writer.await.unwrap());
    let text = String::from_utf8_lossy(&answer);
    assert!(text.starts_with("HTTP/1.1 200"), "answer: {text:?}");
    assert!(text.ends_with(&format!("len:{total}")), "the backend got: {text:?}");
}
