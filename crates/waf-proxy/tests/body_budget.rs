// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The request-body budget, the pace of a body and the connection timeouts of `[limits]`
//! (FIX-BODYMEM).
//!
//! Before, every body was read whole up to `max_body_size` with no bound across requests and no
//! time limit: k h2 connections x 200 streams of bodies sent but never finished made the proxy
//! hold k x 200 x `max_body_size` until it was OOM-killed. These tests hold bodies open from the
//! client side and check that:
//!
//! - what the proxy accepts stays under the budget (plus the h2 connection windows), where the
//!   same load without a budget takes everything (the bite runs in CI too);
//! - a client that stops sending, or sends too slowly, loses its share of the budget (408), so a
//!   legitimate upload gets through; without a minimum rate it waits and gets 503 (the bite);
//! - blocking answers 503 / 408 and forwards nothing; detection-only forwards uninspected;
//! - a per-client share refuses its own client at once and lets another one through;
//! - an h1 request head sent halfway is closed after `header_read_timeout_ms`;
//! - the h2 SETTINGS announce `h2_max_concurrent_streams`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use waf_core::{Config, WafMode};
use waf_proxy::Proxy;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

/// A backend that answers `len:<bytes of the request body>`.
async fn start_length_backend() -> SocketAddr {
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

/// A config with no time limit on bodies and no budget; each test sets what it checks.
async fn base_config() -> Config {
    let backend = start_length_backend().await;
    let mut c = Config::default();
    c.proxy.listen = "127.0.0.1:0".parse().unwrap();
    c.proxy.backend = format!("http://{backend}");
    c.waf.mode = WafMode::Blocking;
    c.limits.body_budget_bytes = Some(0);
    c.limits.body_min_rate_bytes_per_s = 0;
    c.limits.body_idle_timeout_ms = 0;
    c.metrics.enabled = true;
    c.metrics.listen = "127.0.0.1:0".parse().unwrap();
    c
}

struct Running {
    addr: SocketAddr,
    metrics: SocketAddr,
}

async fn start(c: &Config) -> Running {
    let proxy = Proxy::bind(c).await.unwrap();
    let addr = proxy.local_addr().unwrap();
    let metrics = proxy.metrics_addr().unwrap();
    tokio::spawn(proxy.run());
    Running { addr, metrics }
}

async fn metrics_text(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nhost: m\r\nconnection: close\r\n\r\n").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

fn metric(text: &str, series: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(series).and_then(|v| v.trim().parse().ok()))
        .unwrap_or_else(|| panic!("no series {series}"))
}

// ── h1 raw helpers ───────────────────────────────────────────────────────────

/// A connection holding a body: declares `declared` bytes, sends `first`, then `trickle` more
/// one byte every `every` (if any), and then nothing. Returns the status line it got, or "" if
/// the proxy closed the connection without one.
async fn h1_holder(
    addr: SocketAddr,
    xff: Option<&'static str>,
    declared: usize,
    first: usize,
    trickle: usize,
    every: Duration,
) -> String {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = stream.into_split();
    let xff = xff.map(|ip| format!("x-forwarded-for: {ip}\r\n")).unwrap_or_default();
    let head = format!(
        "POST /upload HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/octet-stream\r\n{xff}content-length: {declared}\r\n\r\n"
    );
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await.ok()?;
        wr.write_all(&vec![b'a'; first]).await.ok()?;
        for _ in 0..trickle {
            tokio::time::sleep(every).await;
            wr.write_all(b"a").await.ok()?;
        }
        // Hold the connection open: the body never ends.
        tokio::time::sleep(Duration::from_secs(60)).await;
        Some(wr)
    });
    let status = read_status(&mut rd, Duration::from_secs(30)).await;
    writer.abort();
    status
}

async fn read_status(rd: &mut tokio::net::tcp::OwnedReadHalf, within: Duration) -> String {
    let mut answer = Vec::new();
    let mut buf = [0u8; 1024];
    let _ = tokio::time::timeout(within, async {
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
    String::from_utf8_lossy(&answer).lines().next().unwrap_or("").to_string()
}

/// A complete POST of `len` bytes sent at once; returns the status line and the body.
async fn post(addr: SocketAddr, xff: Option<&str>, len: usize) -> (String, String) {
    let xff = xff.map(|ip| format!("x-forwarded-for: {ip}\r\n")).unwrap_or_default();
    let (mut rd, mut wr) = TcpStream::connect(addr).await.unwrap().into_split();
    let head = format!(
        "POST /upload HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/octet-stream\r\n{xff}content-length: {len}\r\nconnection: close\r\n\r\n"
    );
    // The proxy may answer (and close) before taking the whole body: read while writing, so the
    // answer is not lost to a reset, and keep the socket open until it is read.
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await.ok()?;
        wr.write_all(&vec![b'a'; len]).await.ok()?;
        tokio::time::sleep(Duration::from_secs(30)).await;
        Some(wr)
    });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), rd.read_to_end(&mut out)).await;
    writer.abort();
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text.lines().next().unwrap_or("").to_string();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

// ── h2: memory under the budget ──────────────────────────────────────────────

/// A request body that yields its bytes in 16 KiB frames, then never ends.
struct Held {
    left: usize,
}

/// A client socket that counts the bytes written to it. h2 flow control lets the client put on
/// the wire at most what the proxy has read plus the connection window (1 MiB), so this counts
/// what the proxy took, give or take a window, whatever the client's h2 layer buffers.
struct Counting {
    inner: TcpStream,
    written: Arc<AtomicUsize>,
}

impl tokio::io::AsyncRead for Counting {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Counting {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            self.written.fetch_add(*n, Ordering::Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Body for Held {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.left == 0 {
            return Poll::Pending;
        }
        let n = self.left.min(16 * KIB);
        self.left -= n;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'a'; n])))))
    }
}

const H2_CONNS: usize = 4;
const H2_STREAMS: usize = 32;
const H2_LIMIT: usize = 256 * KIB;

/// Open `H2_CONNS` h2 connections of `H2_STREAMS` streams, each sending `H2_LIMIT - 1` bytes and
/// never finishing; return how many bytes went on the wire once that stops growing.
async fn hold_h2_streams(addr: SocketAddr) -> usize {
    let pulled = Arc::new(AtomicUsize::new(0));
    let mut keep = Vec::new();
    for _ in 0..H2_CONNS {
        let inner = TcpStream::connect(addr).await.unwrap();
        let io = TokioIo::new(Counting { inner, written: Arc::clone(&pulled) });
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.unwrap();
        keep.push(tokio::spawn(conn).abort_handle());
        for _ in 0..H2_STREAMS {
            sender.ready().await.unwrap();
            let req = Request::post(format!("http://{addr}/upload"))
                .header("content-type", "application/octet-stream")
                .body(Held { left: H2_LIMIT - 1 })
                .unwrap();
            keep.push(tokio::spawn(sender.send_request(req)).abort_handle());
        }
        keep.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(sender);
        }).abort_handle());
    }
    // Settled: unchanged for 1 s (at most 20 s).
    let mut last = 0;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = pulled.load(Ordering::Relaxed);
        if now == last || Instant::now() > deadline {
            for task in keep {
                task.abort();
            }
            return now;
        }
        last = now;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_h2_streams_stay_under_the_budget() {
    let mut c = base_config().await;
    c.limits.max_body_size = H2_LIMIT;
    let budget = 2 * MIB;
    c.limits.body_budget_bytes = Some(budget);
    // No request is refused while the load settles: a refused stream's bytes are dropped, its
    // window freed, and the wire count would grow with what is no longer held.
    c.limits.body_budget_wait_ms = 60_000;
    let p = start(&c).await;
    let took = hold_h2_streams(p.addr).await;
    // The budget, plus what the h2 connection windows (1 MiB each) let the client send before
    // the proxy reads, plus framing (headers, 9 bytes per DATA frame).
    let bound = budget + H2_CONNS * MIB + 256 * KIB;
    let attempted = H2_CONNS * H2_STREAMS * (H2_LIMIT - 1);
    eprintln!("with a budget of {budget}: the proxy took {took} of {attempted} bytes (bound {bound})");
    assert!(took <= bound, "the proxy took {took} bytes, over the bound {bound} (budget {budget})");
    let m = metrics_text(p.metrics).await;
    assert!(metric(&m, "waf_body_budget_in_use_bytes") <= budget as u64);
    assert_eq!(metric(&m, "waf_body_budget_bytes"), budget as u64);
    assert!(took < attempted / 2, "took {took} of {attempted}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_budget_held_h2_streams_take_everything_the_scenario_bites() {
    let mut c = base_config().await;
    c.limits.max_body_size = H2_LIMIT;
    let p = start(&c).await;
    let took = hold_h2_streams(p.addr).await;
    let attempted = H2_CONNS * H2_STREAMS * (H2_LIMIT - 1);
    let bound = 2 * MIB + H2_CONNS * MIB + 256 * KIB;
    eprintln!("without a budget: the proxy took {took} of {attempted} bytes");
    assert!(took > 2 * bound, "without a budget the proxy took only {took} bytes (bound with one: {bound})");
    assert!(took >= attempted * 9 / 10, "took {took} of {attempted}");
}

// ── the pace frees the budget ────────────────────────────────────────────────

const LIMIT: usize = 64 * KIB;

/// Three clients hold bodies against a budget of two bodies and a quarter (each pays for its
/// whole declared 64 KiB before reading: two fit, 16 KiB stay free), trickling one byte every
/// 100 ms so the idle timeout never fires; a legitimate 32 KiB upload comes after them.
async fn stalled_holders_and_a_legitimate_upload(min_rate: u64) -> (Vec<String>, String, Duration, String) {
    let mut c = base_config().await;
    c.limits.max_body_size = LIMIT;
    c.limits.body_budget_bytes = Some(2 * LIMIT + 16 * KIB);
    c.limits.body_budget_wait_ms = 3000;
    c.limits.body_min_rate_bytes_per_s = min_rate;
    c.limits.body_min_rate_grace_ms = 300;
    let p = start(&c).await;
    let holders: Vec<_> = (0..3)
        .map(|_| tokio::spawn(h1_holder(p.addr, None, LIMIT, 60 * KIB, 50, Duration::from_millis(100))))
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    let (status, _) = post(p.addr, None, 32 * KIB).await;
    let took = started.elapsed();
    let mut held = Vec::new();
    for h in holders {
        held.push(tokio::time::timeout(Duration::from_secs(10), h).await.map(|r| r.unwrap()).unwrap_or_default());
    }
    (held, status, took, metrics_text(p.metrics).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_minimum_rate_frees_the_budget_held_by_slow_clients() {
    // 60 KiB at 64 KiB/s is due by ~0.94 s: the holders are cut there, the upload gets room.
    let (held, status, took, m) = stalled_holders_and_a_legitimate_upload(64 * KIB as u64).await;
    assert!(status.contains(" 200 "), "the legitimate upload got {status:?} after {took:?}");
    let cut = held.iter().filter(|s| s.contains(" 408 ")).count();
    assert!(cut >= 2, "holders: {held:?}");
    assert!(metric(&m, "waf_body_rejected_total{reason=\"min_rate\",action=\"rejected\"}") >= 2);
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"budget\",action=\"rejected\"}"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_minimum_rate_slow_clients_hold_the_budget_the_scenario_bites() {
    let (_, status, took, m) = stalled_holders_and_a_legitimate_upload(0).await;
    assert!(status.contains(" 503 "), "the upload got {status:?}: the holders kept the budget for free");
    assert!(took >= Duration::from_millis(2900), "refused after {took:?}, before body_budget_wait_ms");
    // The upload, and the third holder, which found no room either.
    assert!(metric(&m, "waf_body_rejected_total{reason=\"budget\",action=\"rejected\"}") >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_body_is_cut_after_the_idle_timeout() {
    let mut c = base_config().await;
    c.limits.max_body_size = LIMIT;
    c.limits.body_idle_timeout_ms = 300;
    let p = start(&c).await;
    let started = Instant::now();
    let status = h1_holder(p.addr, None, LIMIT, 10 * KIB, 0, Duration::ZERO).await;
    let took = started.elapsed();
    assert!(status.contains(" 408 "), "status {status:?}");
    assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(5), "cut after {took:?}");
    let m = metrics_text(p.metrics).await;
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"idle\",action=\"rejected\"}"), 1);
    assert_eq!(metric(&m, "waf_requests_total{decision=\"bad_request\"}"), 1);
}

// ── blocking vs detection-only ───────────────────────────────────────────────

/// One client holds the whole budget (one body's worth); a second POST finds no room.
async fn budget_full(mode: WafMode) -> (String, String, Duration, String) {
    let mut c = base_config().await;
    c.waf.mode = mode;
    c.limits.max_body_size = LIMIT;
    c.limits.body_budget_bytes = Some(LIMIT + 1);
    c.limits.body_budget_wait_ms = 300;
    let p = start(&c).await;
    let holder = tokio::spawn(h1_holder(p.addr, None, LIMIT, LIMIT - 1, 0, Duration::ZERO));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    let (status, body) = post(p.addr, None, 32 * KIB).await;
    let took = started.elapsed();
    holder.abort();
    (status, body, took, metrics_text(p.metrics).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_budget_answers_503_when_blocking_and_forwards_nothing() {
    let (status, body, took, m) = budget_full(WafMode::Blocking).await;
    assert!(status.contains(" 503 "), "status {status:?}");
    assert!(!body.contains("len:"), "nothing reaches the backend: {body:?}");
    assert!(took >= Duration::from_millis(250), "refused after {took:?}, before the wait");
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"budget\",action=\"rejected\"}"), 1);
    assert_eq!(metric(&m, "waf_requests_total{decision=\"overloaded\"}"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_budget_forwards_uninspected_in_detection_only() {
    let (status, body, _, m) = budget_full(WafMode::DetectionOnly).await;
    assert!(status.contains(" 200 "), "status {status:?}");
    assert_eq!(body, format!("len:{}", 32 * KIB), "the whole body is streamed to the backend");
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"budget\",action=\"skipped\"}"), 1);
    assert_eq!(metric(&m, "waf_requests_total{decision=\"overloaded\"}"), 0);
}

/// A body that arrives complete but slower than the minimum rate.
async fn slow_but_complete(mode: WafMode) -> (String, String) {
    let mut c = base_config().await;
    c.waf.mode = mode;
    c.limits.max_body_size = LIMIT;
    c.limits.body_min_rate_bytes_per_s = 16 * KIB as u64;
    c.limits.body_min_rate_grace_ms = 200;
    let p = start(&c).await;
    let (mut rd, mut wr) = TcpStream::connect(p.addr).await.unwrap().into_split();
    let len = 32 * KIB;
    let head = format!("POST /upload HTTP/1.1\r\nhost: x\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n");
    // Read while writing: an answer that comes mid-body must not be lost to a reset.
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await.ok()?;
        // 8 KiB/s, half the minimum: 4 s for the whole body.
        for _ in 0..len / (2 * KIB) {
            wr.write_all(&[b'a'; 2 * KIB]).await.ok()?;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Some(wr)
    });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut out)).await;
    writer.abort();
    let text = String::from_utf8_lossy(&out).to_string();
    (text.lines().next().unwrap_or("").to_string(), text.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_body_is_408_when_blocking() {
    let (status, body) = slow_but_complete(WafMode::Blocking).await;
    assert!(status.contains(" 408 "), "status {status:?}");
    assert!(!body.contains("len:"), "nothing reaches the backend: {body:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_body_is_streamed_uninspected_in_detection_only() {
    let (status, body) = slow_but_complete(WafMode::DetectionOnly).await;
    assert!(status.contains(" 200 "), "status {status:?}");
    assert_eq!(body, format!("len:{}", 32 * KIB), "the rest of the stream reaches the backend");
}

// ── per-client share ─────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_over_its_share_gets_503_and_another_client_passes() {
    let mut c = base_config().await;
    c.limits.max_body_size = LIMIT;
    c.limits.body_budget_bytes = Some(16 * LIMIT);
    c.limits.body_budget_per_client_bytes = LIMIT + 1;
    c.limits.body_budget_wait_ms = 3000;
    // The client is the IP the load balancer reports (the proxy sees every client from 127.0.0.1).
    c.network.trusted_proxies = vec!["127.0.0.1/32".into()];
    let p = start(&c).await;
    let holder = tokio::spawn(h1_holder(p.addr, Some("10.0.0.1"), LIMIT, LIMIT - 1, 0, Duration::ZERO));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    let (same, _) = post(p.addr, Some("10.0.0.1"), 32 * KIB).await;
    assert!(same.contains(" 503 "), "same client: {same:?}");
    assert!(started.elapsed() < Duration::from_millis(1500), "refused at once, not after the budget wait");

    let (other, body) = post(p.addr, Some("10.0.0.2"), 32 * KIB).await;
    assert!(other.contains(" 200 "), "another client: {other:?}");
    assert_eq!(body, format!("len:{}", 32 * KIB));
    holder.abort();
    let m = metrics_text(p.metrics).await;
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"client_share\",action=\"rejected\"}"), 1);
}

// ── connection timeouts ──────────────────────────────────────────────────────

/// Send half a request head and wait: how long until the proxy closes the connection.
async fn half_a_head(header_read_timeout_ms: u64) -> Option<Duration> {
    let mut c = base_config().await;
    c.limits.header_read_timeout_ms = header_read_timeout_ms;
    let p = start(&c).await;
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nuser-agent: slow").await.unwrap();
    let started = Instant::now();
    let mut buf = [0u8; 1024];
    let mut answer = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => answer.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    closed.ok().map(|_| started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_sent_h1_head_is_closed_after_the_header_timeout() {
    let closed = half_a_head(300).await.expect("the connection stayed open");
    assert!(closed >= Duration::from_millis(250) && closed < Duration::from_secs(2), "closed after {closed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_header_timeout_a_half_sent_head_stays_open_the_scenario_bites() {
    assert_eq!(half_a_head(0).await, None, "closed with no header timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_settings_announce_the_stream_limit() {
    let mut c = base_config().await;
    c.limits.h2_max_concurrent_streams = 7;
    let p = start(&c).await;
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    // Client preface and an empty SETTINGS frame.
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
    s.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    // The server's first frame is its SETTINGS: 9-byte header, then 6-byte entries.
    let mut header = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut header)).await.unwrap().unwrap();
    assert_eq!(header[3], 4, "a SETTINGS frame");
    let len = (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).await.unwrap();
    let max_streams = payload
        .chunks(6)
        .find(|e| u16::from_be_bytes([e[0], e[1]]) == 0x3)
        .map(|e| u32::from_be_bytes([e[2], e[3], e[4], e[5]]));
    assert_eq!(max_streams, Some(7));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_budget_smaller_than_one_body_is_refused_at_bind() {
    let mut c = base_config().await;
    c.limits.max_body_size = LIMIT;
    c.limits.body_budget_bytes = Some(LIMIT);
    let err = Proxy::bind(&c).await.err().expect("bind must refuse it");
    assert!(err.to_string().contains("body_budget_bytes"), "{err}");
}
