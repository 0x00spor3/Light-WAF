// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Inspection off the async workers (`[inspection]`, FIX-RUNTIME), through the real proxy.
//!
//! A slow module stands in for an expensive body: it sleeps on bodies of 60 KB or more, as a
//! hostile 1 MiB body keeps a CPU busy for ~0.3 s. The proxy runs on its own runtime with two
//! workers, like the two-CPU bench container, so the test client is never slowed by it.
//!
//! - With the large lane saturated, a small request and `/metrics` still answer quickly.
//! - The same load with every request inline makes them wait: the scenario bites.
//! - A full lane: 503 + Retry-After in blocking mode (never forwarded uninspected), forwarded
//!   uninspected in detection-only mode (never 503), with the metrics and the warnings.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use waf_core::{Config, Decision, Phase, RequestContext, WafMode, WafModule};
use waf_proxy::Proxy;

type TestBody = BoxBody<Bytes, hyper::Error>;

/// Bodies from this size make [`SlowModule`] sleep: above the default `large_min_bytes`.
const SLOW_FROM: usize = 60_000;
const LARGE_BODY: usize = 100 * 1024;

/// Sleeps `delay` on a large body, counting the bodies it inspected. Structural, so it runs
/// whether or not the content prefilter finds a candidate.
struct SlowModule {
    delay: Duration,
    inspected: Arc<AtomicUsize>,
}

impl WafModule for SlowModule {
    fn id(&self) -> &str {
        "slow"
    }
    fn phase(&self) -> Phase {
        Phase::Headers
    }
    fn init(&mut self, _: &Config) {}
    fn structural(&self) -> bool {
        true
    }
    fn inspect(&self, ctx: &RequestContext) -> Decision {
        if ctx.body.len() >= SLOW_FROM {
            self.inspected.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
        }
        Decision::Allow
    }
}

fn client() -> Client<HttpConnector, TestBody> {
    Client::builder(TokioExecutor::new()).build(HttpConnector::new())
}

/// A backend that answers `ok` and counts the requests that reached it.
async fn start_backend(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
                            let hits = Arc::clone(&hits);
                            async move {
                                let _ = req.into_body().collect().await;
                                hits.fetch_add(1, Ordering::SeqCst);
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                            }
                        }),
                    )
                    .await
                    .ok();
            });
        }
    });
    addr
}

fn config(backend: SocketAddr, mode: WafMode) -> Config {
    let mut c = Config::default();
    c.proxy.listen = "127.0.0.1:0".parse().unwrap();
    c.proxy.backend = format!("http://{backend}");
    c.waf.mode = mode;
    c.metrics.enabled = true;
    c.metrics.listen = "127.0.0.1:0".parse().unwrap();
    c
}

struct Running {
    addr: SocketAddr,
    metrics: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    done: Option<std::sync::mpsc::Receiver<()>>,
}

/// Start the proxy on a runtime of its own with two workers.
fn start_proxy(cfg: Config, module: SlowModule) -> Running {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let proxy = Proxy::bind_with_modules(&cfg, vec![Box::new(module)]).await.unwrap();
            ready_tx.send((proxy.local_addr().unwrap(), proxy.metrics_addr().unwrap())).unwrap();
            proxy.run_with_shutdown(async { let _ = shutdown_rx.await; }).await.unwrap();
        });
        let _ = done_tx.send(());
    });
    let (addr, metrics) = ready_rx.recv().unwrap();
    Running { addr, metrics, shutdown: Some(shutdown_tx), done: Some(done_rx) }
}

/// Send a request; return its status, its `Retry-After` and how long it took.
async fn send(req: Request<TestBody>) -> (u16, Option<String>, Duration) {
    let start = Instant::now();
    let resp = client().request(req).await.unwrap();
    let retry = resp.headers().get("retry-after").map(|v| v.to_str().unwrap().to_string());
    let status = resp.status().as_u16();
    let _ = resp.into_body().collect().await;
    (status, retry, start.elapsed())
}

fn large_post(addr: SocketAddr) -> Request<TestBody> {
    Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/upload"))
        .header("content-type", "text/plain")
        .body(Full::new(Bytes::from(vec![b'a'; LARGE_BODY])).map_err(|never| match never {}).boxed())
        .unwrap()
}

fn get(url: String) -> Request<TestBody> {
    Request::builder().uri(url).body(Empty::new().map_err(|never| match never {}).boxed()).unwrap()
}

async fn metrics_text(addr: SocketAddr) -> String {
    let resp = client().request(get(format!("http://{addr}/metrics"))).await.unwrap();
    String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

/// Four slow large bodies at once on two large-lane threads, then a small request and a
/// `/metrics` probe while they run. Returns the latencies of the small request and the probe,
/// and the statuses of the large ones.
async fn small_and_probe_under_load(inline_max_bytes: usize) -> (Duration, Duration, Vec<u16>) {
    let backend = start_backend(Arc::new(AtomicUsize::new(0))).await;
    let mut cfg = config(backend, WafMode::Blocking);
    cfg.inspection.pool_threads = 2;
    cfg.inspection.medium_threads = 1;
    cfg.inspection.inline_max_bytes = inline_max_bytes;
    let proxy = start_proxy(cfg, SlowModule { delay: Duration::from_millis(1500), inspected: Arc::new(AtomicUsize::new(0)) });
    let large: Vec<_> = (0..4).map(|_| tokio::spawn(send(large_post(proxy.addr)))).collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (small, probe) = tokio::join!(
        send(get(format!("http://{}/search?q=books", proxy.addr))),
        send(get(format!("http://{}/metrics", proxy.metrics))),
    );
    assert_eq!((small.0, probe.0), (200, 200));
    let mut statuses = Vec::new();
    for l in large {
        statuses.push(l.await.unwrap().0);
    }
    (small.2, probe.2, statuses)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saturated_large_lane_leaves_small_requests_and_probes_fast() {
    let (small, probe, large) = small_and_probe_under_load(4096).await;
    assert!(small < Duration::from_millis(300), "small request took {small:?} behind the large lane");
    assert!(probe < Duration::from_millis(300), "metrics probe took {probe:?} behind the large lane");
    // They waited at most one inspection (1.5 s), under the 2 s queue timeout: all served.
    assert_eq!(large, vec![200; 4]);
}

/// The same load with every request inline on the two workers: the small request and the probe
/// wait for a sleeping worker. This is what the test above guards against; if it stopped
/// holding, the scenario would no longer prove anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inline_inspection_makes_them_wait_the_scenario_bites() {
    let (small, probe, _) = small_and_probe_under_load(usize::MAX).await;
    assert!(
        small >= Duration::from_millis(1000) || probe >= Duration::from_millis(1000),
        "inline inspection should hold the workers: small {small:?}, probe {probe:?}"
    );
}

/// One large-lane thread, a queue of one, a 300 ms wait. A holds the thread for 1.5 s; B waits
/// and times out; C finds B already waiting and is refused at once.
async fn full_lane(mode: WafMode) -> (Vec<(u16, Option<String>, Duration)>, usize, usize, String) {
    let hits = Arc::new(AtomicUsize::new(0));
    let backend = start_backend(Arc::clone(&hits)).await;
    let mut cfg = config(backend, mode);
    cfg.inspection.pool_threads = 1;
    cfg.inspection.medium_threads = 1;
    cfg.inspection.max_queue = 1;
    cfg.inspection.queue_timeout_ms = 300;
    let inspected = Arc::new(AtomicUsize::new(0));
    let proxy = start_proxy(cfg, SlowModule { delay: Duration::from_millis(1500), inspected: Arc::clone(&inspected) });
    let a = tokio::spawn(send(large_post(proxy.addr)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let b = tokio::spawn(send(large_post(proxy.addr)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let c = send(large_post(proxy.addr)).await;
    let b = b.await.unwrap();
    let a = a.await.unwrap();
    let text = metrics_text(proxy.metrics).await;
    (vec![a, b, c], hits.load(Ordering::SeqCst), inspected.load(Ordering::SeqCst), text)
}

fn line(text: &str, wanted: &str) -> bool {
    text.lines().any(|l| l == wanted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_mode_answers_503_and_never_forwards_uninspected() {
    let (r, hits, inspected, text) = full_lane(WafMode::Blocking).await;
    let (a, b, c) = (&r[0], &r[1], &r[2]);
    assert_eq!(a.0, 200);
    assert_eq!((b.0, b.1.as_deref()), (503, Some("1")), "B: timed out in the queue");
    assert!(b.2 >= Duration::from_millis(300), "B waited the queue timeout, took {:?}", b.2);
    assert_eq!((c.0, c.1.as_deref()), (503, Some("1")), "C: the queue was full");
    assert!(c.2 < Duration::from_millis(250), "C is refused at once, took {:?}", c.2);
    assert_eq!((hits, inspected), (1, 1), "only A was inspected and only A reached the backend");
    for wanted in [
        "waf_inspection_rejected_total{lane=\"large\",reason=\"timeout\",action=\"rejected\"} 1",
        "waf_inspection_rejected_total{lane=\"large\",reason=\"queue_full\",action=\"rejected\"} 1",
        "waf_inspection_rejected_total{lane=\"large\",reason=\"timeout\",action=\"skipped\"} 0",
        "waf_requests_total{decision=\"overloaded\"} 2",
        "waf_inspection_queue_depth{lane=\"large\"} 0",
        "waf_inspection_in_flight{lane=\"large\"} 0",
    ] {
        assert!(line(&text, wanted), "missing {wanted:?} in\n{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detection_only_forwards_uninspected_and_never_answers_503() {
    let (r, hits, inspected, text) = full_lane(WafMode::DetectionOnly).await;
    assert!(r.iter().all(|x| x.0 == 200 && x.1.is_none()), "statuses: {r:?}");
    assert!(r[2].2 < Duration::from_millis(250), "C is forwarded at once, took {:?}", r[2].2);
    assert_eq!(hits, 3, "all three reach the backend");
    assert_eq!(inspected, 1, "B and C were forwarded without inspection");
    for wanted in [
        "waf_inspection_rejected_total{lane=\"large\",reason=\"timeout\",action=\"skipped\"} 1",
        "waf_inspection_rejected_total{lane=\"large\",reason=\"queue_full\",action=\"skipped\"} 1",
        "waf_inspection_rejected_total{lane=\"large\",reason=\"timeout\",action=\"rejected\"} 0",
        "waf_requests_total{decision=\"overloaded\"} 0",
        "waf_requests_total{decision=\"allowed\"} 3",
    ] {
        assert!(line(&text, wanted), "missing {wanted:?} in\n{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_waits_for_an_inspection_running_on_a_lane() {
    let backend = start_backend(Arc::new(AtomicUsize::new(0))).await;
    let mut cfg = config(backend, WafMode::Blocking);
    cfg.inspection.pool_threads = 1;
    let mut proxy = start_proxy(cfg, SlowModule { delay: Duration::from_millis(800), inspected: Arc::new(AtomicUsize::new(0)) });
    let inflight = tokio::spawn(send(large_post(proxy.addr)));
    tokio::time::sleep(Duration::from_millis(200)).await;
    proxy.shutdown.take().unwrap().send(()).unwrap();
    assert_eq!(inflight.await.unwrap().0, 200, "the request being inspected completes");
    let done = proxy.done.take().unwrap();
    tokio::task::spawn_blocking(move || done.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("the proxy finished draining");
}
