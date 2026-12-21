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
//! - the h2 SETTINGS announce `h2_max_concurrent_streams`;
//! - request heads that declare a body and send none (h1 and h2, reconnecting) do not fill the
//!   budget (AUDIT-MEM D1), and a large request head within `[limits]` still passes;
//! - a reload cannot raise `max_body_size` above the budget fixed at startup (AUDIT-MEM D3);
//! - under pressure (a request waiting for room), the slowest body under the pressure rate is
//!   cut, one at a time, so slow holders at the minimum rate no longer keep legitimate uploads
//!   out (without the pressure rate they do: the bite); a slow legitimate upload passes when
//!   nobody waits for room and is cut only when its slowness keeps another request out
//!   (FIX-BODYMEM-3).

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
    c.limits.body_pressure_min_rate_bytes_per_s = 0;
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

/// What the proxy may take from `H2_CONNS` x `H2_STREAMS` held streams with a budget of
/// `budget`: the budget; what the h2 connection windows (1 MiB each) let the client send before
/// the proxy reads; one frame (16 KiB) per stream waiting for room, read before it is charged (an
/// h2 frame is charged once received, AUDIT-MEM D1, and reading it opens the window again); and
/// framing (headers, 9 bytes per DATA frame).
const fn h2_bound(budget: usize) -> usize {
    budget + H2_CONNS * MIB + H2_CONNS * H2_STREAMS * 16 * KIB + 256 * KIB
}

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
    let bound = h2_bound(budget);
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
    let bound = h2_bound(2 * MIB);
    eprintln!("without a budget: the proxy took {took} of {attempted} bytes");
    assert!(took > 2 * bound, "without a budget the proxy took only {took} bytes (bound with one: {bound})");
    assert!(took >= attempted * 9 / 10, "took {took} of {attempted}");
}

// ── the pace frees the budget ────────────────────────────────────────────────

const LIMIT: usize = 64 * KIB;

/// Three clients hold bodies of 64 KiB (60 KiB sent at once, then one byte every 100 ms so the
/// idle timeout never fires) against a budget of the three and 8 KiB: once they hold their
/// bodies and the credit for the last read, less is left than the read credit of a legitimate
/// 32 KiB upload that comes after them.
async fn stalled_holders_and_a_legitimate_upload(min_rate: u64) -> (Vec<String>, String, Duration, String) {
    let mut c = base_config().await;
    c.limits.max_body_size = LIMIT;
    c.limits.body_budget_bytes = Some(3 * LIMIT + 8 * KIB);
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

// ── a request head alone (AUDIT-MEM D1) ──────────────────────────────────────

/// h1 clients that send a request head declaring a 1 MiB body and none of it, and reconnect as
/// soon as the proxy answers or closes, until `stop`. Returns the heads sent.
async fn h1_heads_only(addr: SocketAddr, stop: Instant) -> usize {
    let mut sent = 0;
    while Instant::now() < stop {
        let Ok(stream) = TcpStream::connect(addr).await else { continue };
        let (mut rd, mut wr) = stream.into_split();
        let head = format!(
            "POST /upload HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/octet-stream\r\ncontent-length: {MIB}\r\n\r\n"
        );
        if wr.write_all(head.as_bytes()).await.is_err() {
            continue;
        }
        sent += 1;
        let left = stop.saturating_duration_since(Instant::now());
        read_status(&mut rd, left).await;
    }
    sent
}

/// The most `waf_body_budget_in_use_bytes` showed, sampled every 50 ms for `during`.
async fn max_in_use(metrics: SocketAddr, during: Duration) -> u64 {
    let until = Instant::now() + during;
    let mut most = 0;
    while Instant::now() < until {
        most = most.max(metric(&metrics_text(metrics).await, "waf_body_budget_in_use_bytes"));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    most
}

/// The largest read credit an h1 body may be charged ahead (`read_cap::READ_CAP` is at most this).
const H1_CREDIT_AT_MOST: usize = 64 * KIB;

const HEAD_CONNS: usize = 16;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_request_heads_alone_do_not_fill_the_budget() {
    let mut c = base_config().await;
    c.limits.max_body_size = MIB;
    c.limits.body_budget_bytes = Some(2 * MIB);
    c.limits.body_first_byte_timeout_ms = 300;
    let p = start(&c).await;
    let stop = Instant::now() + Duration::from_millis(2500);
    let attackers: Vec<_> = (0..HEAD_CONNS).map(|_| tokio::spawn(h1_heads_only(p.addr, stop))).collect();
    let held = max_in_use(p.metrics, Duration::from_millis(1500)).await;
    let started = Instant::now();
    let (status, body) = post(p.addr, None, 256 * KIB).await;
    let took = started.elapsed();
    let mut sent = 0;
    for a in attackers {
        sent += a.await.unwrap();
    }
    let m = metrics_text(p.metrics).await;
    eprintln!("{HEAD_CONNS} h1 connections sent {sent} heads; the budget held at most {held} of {} bytes", 2 * MIB);
    // Before the fix each head was charged 408 KiB ahead of a read that brought nothing: five
    // of them filled the budget, and the upload waited, then got 503.
    assert!(held <= (HEAD_CONNS * H1_CREDIT_AT_MOST) as u64, "heads alone held {held} bytes of the budget");
    assert!(status.contains(" 200 "), "the legitimate upload got {status:?} after {took:?}");
    assert_eq!(body, format!("len:{}", 256 * KIB));
    assert!(took < Duration::from_secs(1), "the upload waited {took:?}");
    assert!(sent > HEAD_CONNS, "the heads did not reconnect: {sent}");
    assert!(metric(&m, "waf_body_rejected_total{reason=\"first_byte\",action=\"rejected\"}") >= HEAD_CONNS as u64);
}

/// `conns` h2 connections of `streams` streams; each stream sends its HEADERS without
/// END_STREAM and no DATA, and is reopened as soon as the proxy answers it, until `stop`.
/// Returns the streams opened.
async fn h2_heads_only(addr: SocketAddr, conns: usize, streams: usize, stop: Instant) -> usize {
    let opened = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    let mut keep = Vec::new();
    for _ in 0..conns {
        let io = TokioIo::new(TcpStream::connect(addr).await.unwrap());
        let (sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.unwrap();
        keep.push(tokio::spawn(conn).abort_handle());
        for _ in 0..streams {
            let mut sender = sender.clone();
            let opened = Arc::clone(&opened);
            tasks.push(tokio::spawn(async move {
                while Instant::now() < stop {
                    if sender.ready().await.is_err() {
                        return;
                    }
                    let req = Request::post(format!("http://{addr}/upload"))
                        .header("content-type", "application/octet-stream")
                        .body(Held { left: 0 })
                        .unwrap();
                    opened.fetch_add(1, Ordering::Relaxed);
                    let left = stop.saturating_duration_since(Instant::now());
                    let _ = tokio::time::timeout(left, sender.send_request(req)).await;
                }
            }));
        }
    }
    for t in tasks {
        t.await.ok();
    }
    for k in keep {
        k.abort();
    }
    opened.load(Ordering::Relaxed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_request_heads_alone_do_not_fill_the_budget() {
    let mut c = base_config().await;
    c.limits.max_body_size = MIB;
    c.limits.body_budget_bytes = Some(2 * MIB);
    // Streams that send nothing are cut after the grace period, and reopened.
    c.limits.body_min_rate_bytes_per_s = 4096;
    c.limits.body_min_rate_grace_ms = 300;
    let p = start(&c).await;
    let (conns, streams) = (4, 50);
    let stop = Instant::now() + Duration::from_millis(2500);
    let attacker = tokio::spawn(h2_heads_only(p.addr, conns, streams, stop));
    let held = max_in_use(p.metrics, Duration::from_millis(1500)).await;
    let started = Instant::now();
    let (status, body) = post(p.addr, None, 256 * KIB).await;
    let took = started.elapsed();
    let opened = attacker.await.unwrap();
    eprintln!("{conns} h2 connections opened {opened} streams; the budget held at most {held} of {} bytes", 2 * MIB);
    // Before the fix each stream was charged 16 KiB ahead of a frame that never came: 200
    // streams asked for 3.2 MiB of a 2 MiB budget, and the upload waited, then got 503.
    assert_eq!(held, 0, "streams with no DATA held {held} bytes of the budget");
    assert!(status.contains(" 200 "), "the legitimate upload got {status:?} after {took:?}");
    assert_eq!(body, format!("len:{}", 256 * KIB));
    assert!(took < Duration::from_secs(1), "the upload waited {took:?}");
    assert!(opened > conns * streams, "the streams were not reopened: {opened}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_request_head_within_the_limits_still_passes() {
    // The default `[limits]`: 100 headers, 8 KiB a value. 45 values of 8000 bytes make a 360 KB
    // head, under hyper's own head limit (`max_buf_size`, 408 KiB), read in capped reads.
    let p = start(&base_config().await).await;
    let mut head = String::from("GET /big HTTP/1.1\r\nhost: x\r\nconnection: close\r\n");
    for i in 0..45 {
        head.push_str(&format!("x-pad-{i}: {}\r\n", "a".repeat(8000)));
    }
    head.push_str("\r\n");
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await.unwrap().unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200"), "{}", text.lines().next().unwrap_or(""));
    assert!(text.ends_with("len:0"), "{text}");
}

// ── reload (AUDIT-MEM D3) ────────────────────────────────────────────────────

fn write_config(tag: &str, contents: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("waf-body-budget-{tag}-{nanos}.toml"));
    std::fs::write(&path, contents).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_cannot_raise_max_body_size_above_the_budget() {
    let mut c = base_config().await;
    c.limits.max_body_size = 256 * KIB;
    c.limits.body_budget_bytes = Some(MIB);
    let backend = c.proxy.backend.clone();
    let proxy = Proxy::bind(&c).await.unwrap();
    let addr = proxy.local_addr().unwrap();
    let reloader = proxy.reloader();
    tokio::spawn(proxy.run());
    let config = |max: usize| {
        format!("[proxy]\nlisten = \"{addr}\"\nbackend = \"{backend}\"\n[waf]\nmode = \"blocking\"\n[limits]\nmax_body_size = {max}\n")
    };

    // Not below the budget fixed at startup: every body over it would wait for room it can
    // never get. Refused; the running limits are kept.
    let path = write_config("over", &config(MIB));
    let err = reloader.reload_from(&path).expect_err("a max_body_size the budget cannot hold");
    std::fs::remove_file(&path).ok();
    let msg = err.to_string();
    assert!(msg.contains("max_body_size") && msg.contains("restart"), "{msg}");
    let (status, _) = post(addr, None, 512 * KIB).await;
    assert!(!status.contains(" 200 "), "the old max_body_size (256 KiB) still applies: {status:?}");

    // Below it: applied.
    let path = write_config("under", &config(512 * KIB));
    reloader.reload_from(&path).unwrap();
    std::fs::remove_file(&path).ok();
    let (status, body) = post(addr, None, 512 * KIB).await;
    assert!(status.contains(" 200 "), "{status:?}");
    assert_eq!(body, format!("len:{}", 512 * KIB));
}

// ── the pace under pressure ──────────────────────────────────────────────────

/// FIX-BODYMEM-2 §3 in small: three clients hold bodies of 64 KiB (60 KiB at once, then one byte
/// every 100 ms), well over the minimum rate (1 KiB/s) for the whole test, against a budget of the
/// three and 8 KiB; a legitimate 32 KiB upload comes 300 ms later and waits for room for up to
/// 3 s. `pressure_rate` 32 KiB/s cuts a holder once its average falls under it (about 1.9 s after
/// it started).
async fn holders_at_the_minimum_rate_and_a_legitimate_upload(
    mode: WafMode,
    pressure_rate: u64,
) -> (Vec<String>, String, String, Duration, String) {
    let mut c = base_config().await;
    c.waf.mode = mode;
    c.limits.max_body_size = LIMIT;
    c.limits.body_budget_bytes = Some(3 * LIMIT + 8 * KIB);
    c.limits.body_budget_wait_ms = 3000;
    c.limits.body_min_rate_bytes_per_s = KIB as u64;
    c.limits.body_min_rate_grace_ms = 300;
    c.limits.body_pressure_min_rate_bytes_per_s = pressure_rate;
    let p = start(&c).await;
    let holders: Vec<_> = (0..3)
        .map(|_| tokio::spawn(h1_holder(p.addr, None, LIMIT, 60 * KIB, 50, Duration::from_millis(100))))
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    let (status, body) = post(p.addr, None, 32 * KIB).await;
    let took = started.elapsed();
    let mut held = Vec::new();
    for h in holders {
        held.push(tokio::time::timeout(Duration::from_secs(8), h).await.map(|r| r.unwrap()).unwrap_or_default());
    }
    (held, status, body, took, metrics_text(p.metrics).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn under_pressure_the_slowest_holder_is_cut_and_the_upload_passes() {
    let (held, status, body, took, m) = holders_at_the_minimum_rate_and_a_legitimate_upload(WafMode::Blocking, 32 * KIB as u64).await;
    assert!(status.contains(" 200 "), "the legitimate upload got {status:?} after {took:?}; holders {held:?}");
    assert_eq!(body, format!("len:{}", 32 * KIB));
    // One victim is enough room for the upload: one, not all three.
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"pressure\",action=\"rejected\"}"), 1, "holders {held:?}");
    assert_eq!(held.iter().filter(|s| s.contains(" 408 ")).count(), 1, "holders {held:?}");
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"budget\",action=\"rejected\"}"), 0);
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"min_rate\",action=\"rejected\"}"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_pressure_rate_holders_at_the_minimum_rate_keep_the_upload_out_the_scenario_bites() {
    let (held, status, _, took, m) = holders_at_the_minimum_rate_and_a_legitimate_upload(WafMode::Blocking, 0).await;
    assert!(status.contains(" 503 "), "the upload got {status:?}: holders {held:?}");
    assert!(took >= Duration::from_millis(2900), "refused after {took:?}, before body_budget_wait_ms");
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"pressure\",action=\"rejected\"}"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn under_pressure_in_detection_only_the_slowest_body_is_streamed_and_its_room_freed() {
    // The victim is forwarded uninspected; its charge goes once what it had read is handed to the
    // backend, or the upload would still find no room.
    let (_, status, body, took, m) = holders_at_the_minimum_rate_and_a_legitimate_upload(WafMode::DetectionOnly, 32 * KIB as u64).await;
    assert!(status.contains(" 200 "), "the legitimate upload got {status:?} after {took:?}");
    assert_eq!(body, format!("len:{}", 32 * KIB));
    assert!(took < Duration::from_millis(2900), "it got room from the victim, not by being skipped: {took:?}");
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"pressure\",action=\"skipped\"}"), 1);
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"budget\",action=\"skipped\"}"), 0);
}

/// A POST of `len` bytes sent `chunk` bytes every `every`; its status line, its body, how long.
async fn paced_post(addr: SocketAddr, len: usize, chunk: usize, every: Duration) -> (String, String, Duration) {
    let started = Instant::now();
    let (mut rd, mut wr) = TcpStream::connect(addr).await.unwrap().into_split();
    let head = format!("POST /upload HTTP/1.1\r\nhost: x\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n");
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await.ok()?;
        for _ in 0..len / chunk {
            wr.write_all(&vec![b'a'; chunk]).await.ok()?;
            tokio::time::sleep(every).await;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
        Some(wr)
    });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), rd.read_to_end(&mut out)).await;
    writer.abort();
    let text = String::from_utf8_lossy(&out).to_string();
    (text.lines().next().unwrap_or("").to_string(), text.split("\r\n\r\n").nth(1).unwrap_or("").to_string(), started.elapsed())
}

/// A legitimate upload of 32 KiB at 8 KiB/s: over the minimum rate (1 KiB/s), under the pressure
/// rate (16 KiB/s). Budget: one body. With `contender`, a fast 48 KiB upload comes 1 s later and
/// finds no room.
async fn slow_legitimate_upload(contender: bool) -> ((String, String, Duration), Option<(String, String)>, String) {
    let mut c = base_config().await;
    c.limits.max_body_size = LIMIT;
    c.limits.body_budget_bytes = Some(LIMIT + 1);
    c.limits.body_budget_wait_ms = 3000;
    c.limits.body_min_rate_bytes_per_s = KIB as u64;
    c.limits.body_min_rate_grace_ms = 300;
    c.limits.body_pressure_min_rate_bytes_per_s = 16 * KIB as u64;
    let p = start(&c).await;
    let slow = tokio::spawn(paced_post(p.addr, 32 * KIB, 2 * KIB, Duration::from_millis(250)));
    let other = if contender {
        tokio::time::sleep(Duration::from_secs(1)).await;
        Some(post(p.addr, None, 48 * KIB).await)
    } else {
        None
    };
    let slow = slow.await.unwrap();
    (slow, other, metrics_text(p.metrics).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_legitimate_upload_passes_when_nobody_waits_for_room() {
    let ((status, body, took), _, m) = slow_legitimate_upload(false).await;
    assert!(status.contains(" 200 "), "status {status:?} after {took:?}");
    assert_eq!(body, format!("len:{}", 32 * KIB));
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"pressure\",action=\"rejected\"}"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_legitimate_upload_is_cut_when_its_slowness_keeps_another_request_out() {
    let ((status, _, took), other, m) = slow_legitimate_upload(true).await;
    let (other_status, other_body) = other.unwrap();
    assert!(status.contains(" 408 "), "the slow upload got {status:?} after {took:?}");
    // Cut once the other request waited, not before: past 1 s.
    assert!(took >= Duration::from_millis(950), "cut after {took:?}");
    assert!(other_status.contains(" 200 "), "the other upload got {other_status:?}");
    assert_eq!(other_body, format!("len:{}", 48 * KIB));
    assert_eq!(metric(&m, "waf_body_rejected_total{reason=\"pressure\",action=\"rejected\"}"), 1);
}
