// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Where a request is normalized and inspected (`[inspection]`, ARCHITECTURE §9).
//!
//! Both cost CPU in proportion to the inspected bytes: microseconds for an ordinary request, up
//! to ~0.3 s for a hostile 1 MiB body. Run on the tokio workers, a few such bodies in parallel
//! held every worker, and small requests, health probes and new connections waited behind them
//! for seconds. So:
//!
//! - up to `inline_max_bytes`, a request is inspected inline on its worker (no handoff);
//! - above, it takes a thread of the **medium** lane, or from `large_min_bytes` of the **large**
//!   lane, on tokio's blocking pool. Each lane is a semaphore: at most its number of threads run
//!   at once, which also bounds the scan caches kept between requests (one set per inspection
//!   that ran at the same time) as the worker count used to.
//! - Two lanes, so a 35 KB form never queues behind 1 MiB bodies.
//!
//! A request that finds its lane busy waits, first come first served, for at most
//! `queue_timeout_ms`, behind at most `max_queue` others. What happens past that is the caller's
//! policy (`try_forward`): 503 when blocking, uninspected when detection-only.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use waf_core::InspectionConfig;

use crate::metrics::Metrics;

/// A thread lane. The discriminant indexes the per-lane metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    Medium = 0,
    Large = 1,
}

impl Lane {
    pub(crate) const ALL: [Lane; 2] = [Lane::Medium, Lane::Large];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Lane::Medium => "medium",
            Lane::Large => "large",
        }
    }
}

/// Why a request did not get a thread. The discriminant indexes the metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    /// It waited `queue_timeout_ms`.
    Timeout = 0,
    /// `max_queue` requests were already waiting.
    QueueFull = 1,
}

impl Reason {
    pub(crate) const ALL: [Reason; 2] = [Reason::Timeout, Reason::QueueFull];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Reason::Timeout => "timeout",
            Reason::QueueFull => "queue_full",
        }
    }
}

/// What was done with a request that did not get a thread. The discriminant indexes the metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// Blocking mode: answered 503.
    Rejected = 0,
    /// Detection-only mode: forwarded without inspection.
    Skipped = 1,
}

impl Action {
    pub(crate) const ALL: [Action; 2] = [Action::Rejected, Action::Skipped];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Action::Rejected => "rejected",
            Action::Skipped => "skipped",
        }
    }
}

/// A request that did not get a thread, and how long it waited for one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Refusal {
    pub(crate) reason: Reason,
    pub(crate) waited: Duration,
}

/// The lane of a request with `bytes` inspected bytes; `None` = inline on the worker.
pub(crate) fn lane_for(cfg: &InspectionConfig, bytes: usize) -> Option<Lane> {
    if bytes <= cfg.inline_max_bytes {
        None
    } else if bytes < cfg.large_min_bytes {
        Some(Lane::Medium)
    } else {
        Some(Lane::Large)
    }
}

/// The bytes a request makes the normalizer and the modules read: path, query, headers, body.
/// Headers count: 100 headers of 8 KiB are 800 KiB without any body.
pub(crate) fn inspected_bytes(ctx: &waf_core::RequestContext) -> usize {
    ctx.body.len()
        + ctx.raw_path.len()
        + ctx.query.as_ref().map_or(0, String::len)
        + ctx.headers.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
}

struct LaneState {
    threads: usize,
    slots: Arc<Semaphore>,
    waiting: AtomicUsize,
}

/// The two lanes. Process lifetime: their sizes are fixed at startup.
pub(crate) struct Lanes {
    lanes: [LaneState; 2],
    metrics: Arc<Metrics>,
}

/// A thread of a lane, held for the duration of one inspection. Released on drop, also when the
/// job ends by panicking.
pub(crate) struct Slot {
    lane: Lane,
    metrics: Arc<Metrics>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.metrics.inspection_slot_released(self.lane);
    }
}

/// One place in a lane's queue. Left on drop, so a client that goes away while waiting does
/// not keep counting against `max_queue`.
struct Waiting<'a> {
    lane: Lane,
    state: &'a LaneState,
    metrics: &'a Metrics,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.state.waiting.fetch_sub(1, Ordering::AcqRel);
        self.metrics.inspection_queue_left(self.lane);
    }
}

impl Lanes {
    pub(crate) fn new(medium_threads: usize, large_threads: usize, metrics: Arc<Metrics>) -> Self {
        let lane = |threads: usize| LaneState {
            threads: threads.max(1),
            slots: Arc::new(Semaphore::new(threads.max(1))),
            waiting: AtomicUsize::new(0),
        };
        let lanes = [lane(medium_threads), lane(large_threads)];
        for l in Lane::ALL {
            metrics.inspection_set_threads(l, lanes[l as usize].threads);
        }
        Self { lanes, metrics }
    }

    /// Threads of `lane`.
    pub(crate) fn threads(&self, lane: Lane) -> usize {
        self.lanes[lane as usize].threads
    }

    /// Take a thread of `lane`: at once if one is free, else after waiting at most `timeout`
    /// behind at most `max_queue - 1` others.
    pub(crate) async fn admit(&self, lane: Lane, timeout: Duration, max_queue: usize) -> Result<Slot, Refusal> {
        let state = &self.lanes[lane as usize];
        let start = Instant::now();
        if let Ok(permit) = Arc::clone(&state.slots).try_acquire_owned() {
            return Ok(self.slot(lane, permit, start));
        }
        let ahead = state.waiting.fetch_add(1, Ordering::AcqRel);
        self.metrics.inspection_queue_entered(lane);
        let _place = Waiting { lane, state, metrics: &self.metrics };
        if ahead >= max_queue {
            return Err(Refusal { reason: Reason::QueueFull, waited: start.elapsed() });
        }
        match tokio::time::timeout(timeout, Arc::clone(&state.slots).acquire_owned()).await {
            Ok(Ok(permit)) => Ok(self.slot(lane, permit, start)),
            // The semaphores are never closed; a closed one would only mean no thread.
            Ok(Err(_)) | Err(_) => Err(Refusal { reason: Reason::Timeout, waited: start.elapsed() }),
        }
    }

    fn slot(&self, lane: Lane, permit: OwnedSemaphorePermit, start: Instant) -> Slot {
        self.metrics.inspection_slot_taken(lane, start.elapsed());
        Slot { lane, metrics: Arc::clone(&self.metrics), _permit: permit }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lanes(medium: usize, large: usize) -> (Arc<Lanes>, Arc<Metrics>) {
        let metrics = Arc::new(Metrics::new());
        (Arc::new(Lanes::new(medium, large, Arc::clone(&metrics))), metrics)
    }

    fn has(metrics: &Metrics, line: &str) -> bool {
        metrics.render().lines().any(|l| l == line)
    }

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn lane_by_inspected_bytes() {
        let cfg = InspectionConfig::default();
        assert_eq!(lane_for(&cfg, 0), None);
        assert_eq!(lane_for(&cfg, 4096), None);
        assert_eq!(lane_for(&cfg, 4097), Some(Lane::Medium));
        assert_eq!(lane_for(&cfg, 65_535), Some(Lane::Medium));
        assert_eq!(lane_for(&cfg, 65_536), Some(Lane::Large));
        // inline at or above large: no medium lane at all.
        let mut one = InspectionConfig::default();
        one.inline_max_bytes = 100_000;
        assert_eq!(lane_for(&one, 100_000), None);
        assert_eq!(lane_for(&one, 100_001), Some(Lane::Large));
        // inline 0: everything with a byte goes to a lane.
        let mut none = InspectionConfig::default();
        none.inline_max_bytes = 0;
        assert_eq!(lane_for(&none, 1), Some(Lane::Medium));
    }

    #[test]
    fn inspected_bytes_count_headers_path_query_and_body() {
        let ctx = waf_core::testkit::Request::new()
            .path("/abc")
            .raw_query("q=1")
            .header("x-big", &"a".repeat(5000))
            .body(vec![b'b'; 10], "text/plain")
            .build();
        // 4 + 3 + (5 + 5000) + ("content-type" 12 + "text/plain" 10) + 10
        assert_eq!(inspected_bytes(&ctx), 4 + 3 + 5005 + 22 + 10);
    }

    #[tokio::test]
    async fn a_free_thread_is_taken_at_once_and_released_on_drop() {
        let (lanes, metrics) = lanes(1, 2);
        let a = lanes.admit(Lane::Large, LONG, 4).await.unwrap();
        let b = lanes.admit(Lane::Large, LONG, 4).await.unwrap();
        assert!(has(&metrics, "waf_inspection_in_flight{lane=\"large\"} 2"));
        assert!(has(&metrics, "waf_inspection_threads{lane=\"large\"} 2"));
        assert!(has(&metrics, "waf_inspection_queue_wait_seconds_count{lane=\"large\"} 2"));
        drop((a, b));
        assert!(has(&metrics, "waf_inspection_in_flight{lane=\"large\"} 0"));
    }

    #[tokio::test]
    async fn a_waiter_gets_the_thread_when_it_is_released() {
        let (lanes, metrics) = lanes(1, 1);
        let held = lanes.admit(Lane::Large, LONG, 4).await.unwrap();
        let waiter = tokio::spawn({
            let lanes = Arc::clone(&lanes);
            async move { lanes.admit(Lane::Large, LONG, 4).await.map(|_| ()) }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(has(&metrics, "waf_inspection_queue_depth{lane=\"large\"} 1"));
        drop(held);
        assert!(waiter.await.unwrap().is_ok());
        assert!(has(&metrics, "waf_inspection_queue_depth{lane=\"large\"} 0"));
    }

    #[tokio::test]
    async fn a_busy_lane_times_out() {
        let (lanes, metrics) = lanes(1, 1);
        let _held = lanes.admit(Lane::Large, LONG, 4).await.unwrap();
        let start = Instant::now();
        let refusal = lanes.admit(Lane::Large, Duration::from_millis(100), 4).await.err().unwrap();
        assert_eq!(refusal.reason, Reason::Timeout);
        assert!(start.elapsed() >= Duration::from_millis(100) && refusal.waited >= Duration::from_millis(100));
        assert!(has(&metrics, "waf_inspection_queue_depth{lane=\"large\"} 0"));
        // The other lane is not affected.
        assert!(lanes.admit(Lane::Medium, Duration::ZERO, 0).await.is_ok());
    }

    #[tokio::test]
    async fn a_full_queue_refuses_at_once() {
        let (lanes, _) = lanes(1, 1);
        let _held = lanes.admit(Lane::Large, LONG, 1).await.unwrap();
        let first = tokio::spawn({
            let lanes = Arc::clone(&lanes);
            async move { lanes.admit(Lane::Large, LONG, 1).await.map(|_| ()) }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let start = Instant::now();
        let refusal = lanes.admit(Lane::Large, LONG, 1).await.err().unwrap();
        assert_eq!(refusal.reason, Reason::QueueFull);
        assert!(start.elapsed() < Duration::from_secs(1), "refused at once, not after the timeout");
        first.abort();
    }

    #[tokio::test]
    async fn zero_queue_or_zero_timeout_means_no_waiting() {
        let (lanes, _) = lanes(1, 1);
        let _held = lanes.admit(Lane::Large, LONG, 4).await.unwrap();
        assert_eq!(lanes.admit(Lane::Large, LONG, 0).await.err().unwrap().reason, Reason::QueueFull);
        assert_eq!(lanes.admit(Lane::Large, Duration::ZERO, 4).await.err().unwrap().reason, Reason::Timeout);
    }

    #[tokio::test]
    async fn a_waiter_that_goes_away_leaves_the_queue() {
        let (lanes, metrics) = lanes(1, 1);
        let _held = lanes.admit(Lane::Large, LONG, 1).await.unwrap();
        let gone = tokio::spawn({
            let lanes = Arc::clone(&lanes);
            async move { lanes.admit(Lane::Large, LONG, 1).await.map(|_| ()) }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        gone.abort();
        let _ = gone.await;
        assert!(has(&metrics, "waf_inspection_queue_depth{lane=\"large\"} 0"));
        // Its place is free again: the next one waits (and times out) instead of being refused.
        let refusal = lanes.admit(Lane::Large, Duration::from_millis(20), 1).await.err().unwrap();
        assert_eq!(refusal.reason, Reason::Timeout);
    }
}
