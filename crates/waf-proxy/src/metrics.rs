// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Prometheus metrics (B1). **OPEN baseline** (`BOUNDARY.md` §1.6).
//!
//! Hand-rolled on purpose: the model is **fixed-bucket histograms + `_sum`/`_count`** with
//! NO in-process quantiles — Prometheus computes them at scrape time via `histogram_quantile()`.
//! That keeps the whole thing ~N `AtomicU64` + a trivial text serializer, not worth a dep tree.
//!
//! The metric NAMES and label VALUES are **ABI** (a renamed metric breaks every downstream
//! Grafana query). `decision` is a CLOSED, low-cardinality set; **never** put user-derived data
//! (path, IP, rule_id) in a label — that is the classic cardinality-explosion footgun.
//!
//! Instrumentation is a **pure side effect**: every counter is `AtomicU64` with `Relaxed`
//! ordering, no lock or `.await` on the hot path, so recording can never change a verdict nor
//! perturb the latency it measures. The `Metrics` type is exporter-neutral; [`Metrics::render`]
//! is the Prometheus exporter (the only Prometheus-specific piece). A future OTLP sink would be
//! a second renderer, not a rewrite.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use crate::accept::{self, Reason as AcceptReason};
use crate::body_budget::REASON_LABELS;
use crate::inspection::{Action, Lane, Reason};

/// Final disposition of a request — the closed value set of the `decision` label.
/// Discriminants are the array index into the counters; keep `Outcome::ALL` in sync.
#[derive(Clone, Copy)]
pub enum Outcome {
    /// Forwarded to the backend (whatever status the app returned).
    Allowed,
    /// Anomaly/high-confidence block (403).
    Blocked,
    /// Rate limit exceeded (429).
    RateLimited,
    /// Rejected before forwarding for a malformed/over-limit request (400).
    BadRequest,
    /// The BACKEND failed/timed out/was unreachable — structured upstream error (502/503).
    UpstreamError,
    /// The WAF's OWN machinery errored unexpectedly — catch-all `handle` 502. Distinct from
    /// `UpstreamError` so "backend is down" and "we have a bug" are not conflated.
    InternalError,
    /// No inspection thread within `[inspection]`'s wait or queue bound, or no room in the
    /// request-body budget of `[limits]`, in blocking mode (503).
    Overloaded,
}

impl Outcome {
    const ALL: [Outcome; 7] = [
        Outcome::Allowed,
        Outcome::Blocked,
        Outcome::RateLimited,
        Outcome::BadRequest,
        Outcome::UpstreamError,
        Outcome::InternalError,
        Outcome::Overloaded,
    ];

    fn label(self) -> &'static str {
        match self {
            Outcome::Allowed => "allowed",
            Outcome::Blocked => "blocked",
            Outcome::RateLimited => "rate_limited",
            Outcome::BadRequest => "bad_request",
            Outcome::UpstreamError => "upstream_error",
            Outcome::InternalError => "internal_error",
            Outcome::Overloaded => "overloaded",
        }
    }
}

/// Latency histogram upper bounds in **seconds** (Prometheus base unit). Cumulative `le`
/// buckets are derived at render time; observations above the last bound land only in `+Inf`.
const BUCKETS_SECONDS: [f64; 14] =
    [0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

/// Process-lifetime metrics registry. Shared via `Arc`; lives in `StaticState` so it survives
/// config reloads (like the rate-limit store).
pub struct Metrics {
    /// One counter per `Outcome`, indexed by discriminant.
    requests: [AtomicU64; Outcome::ALL.len()],
    /// Non-cumulative per-bucket counts; rendered cumulatively.
    hist_buckets: [AtomicU64; BUCKETS_SECONDS.len()],
    /// Total observations (the `+Inf` bucket and `_count`).
    hist_count: AtomicU64,
    /// Sum of observed durations, in nanoseconds (integer accumulation; rendered as seconds).
    hist_sum_nanos: AtomicU64,
    /// Where inspection runs (`[inspection]`); per lane where indexed by `Lane`.
    inspection: InspectionMetrics,
    /// The request-body budget and pace of `[limits]` (`body_budget.rs`).
    body: BodyMetrics,
    /// Failed `accept` calls of every listener of the process, by `accept::Reason`.
    accept_errors: [AtomicU64; accept::REASON_LABELS.len()],
}

/// A histogram of the same fixed buckets as the request latency.
#[derive(Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS_SECONDS.len()],
    count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl Histogram {
    fn observe(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        if let Some(i) = BUCKETS_SECONDS.iter().position(|bound| secs <= *bound) {
            self.buckets[i].fetch_add(1, Relaxed);
        }
        self.count.fetch_add(1, Relaxed);
        self.sum_nanos.fetch_add(elapsed.as_nanos() as u64, Relaxed);
    }

    /// `name_bucket{labels,le=..}` cumulative, then `name_sum` and `name_count`.
    fn render(&self, out: &mut String, name: &str, labels: &str) {
        let mut cumulative = 0u64;
        for (i, bound) in BUCKETS_SECONDS.iter().enumerate() {
            cumulative += self.buckets[i].load(Relaxed);
            out.push_str(&format!("{name}_bucket{{{labels},le=\"{bound}\"}} {cumulative}\n"));
        }
        let count = self.count.load(Relaxed);
        out.push_str(&format!("{name}_bucket{{{labels},le=\"+Inf\"}} {count}\n"));
        let sum = self.sum_nanos.load(Relaxed) as f64 / 1e9;
        out.push_str(&format!("{name}_sum{{{labels}}} {sum}\n"));
        out.push_str(&format!("{name}_count{{{labels}}} {count}\n"));
    }
}

#[derive(Default)]
struct InspectionMetrics {
    inline: AtomicU64,
    threads: [AtomicU64; 2],
    queue_depth: [AtomicU64; 2],
    in_flight: [AtomicU64; 2],
    wait: [Histogram; 2],
    /// `[lane][reason][action]`.
    rejected: [[[AtomicU64; 2]; 2]; 2],
}

#[derive(Default)]
struct BodyMetrics {
    capacity: AtomicU64,
    in_use: AtomicU64,
    /// `[reason][action]`, reasons as in `body_budget::REASON_LABELS`.
    rejected: [[AtomicU64; 2]; REASON_LABELS.len()],
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            requests: std::array::from_fn(|_| AtomicU64::new(0)),
            hist_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            hist_count: AtomicU64::new(0),
            hist_sum_nanos: AtomicU64::new(0),
            inspection: InspectionMetrics::default(),
            body: BodyMetrics::default(),
            accept_errors: Default::default(),
        }
    }

    pub(crate) fn accept_error(&self, reason: AcceptReason) {
        self.accept_errors[reason as usize].fetch_add(1, Relaxed);
    }

    /// The size of the request-body budget (0: none).
    pub(crate) fn body_budget_set_capacity(&self, bytes: usize) {
        self.body.capacity.store(bytes as u64, Relaxed);
    }

    pub(crate) fn body_budget_in_use_add(&self, bytes: usize) {
        self.body.in_use.fetch_add(bytes as u64, Relaxed);
    }

    pub(crate) fn body_budget_in_use_sub(&self, bytes: usize) {
        self.body.in_use.fetch_sub(bytes as u64, Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn body_budget_in_use(&self) -> u64 {
        self.body.in_use.load(Relaxed)
    }

    /// A body refused (budget, client share) or cut short (min rate, idle, first byte), by its reason index
    /// (`Refusal` / `Stall` discriminant), and what was done with the request.
    pub(crate) fn body_rejected(&self, reason: usize, action: Action) {
        self.body.rejected[reason][action as usize].fetch_add(1, Relaxed);
    }

    /// A request inspected inline on its async worker.
    pub(crate) fn inspection_inline(&self) {
        self.inspection.inline.fetch_add(1, Relaxed);
    }

    pub(crate) fn inspection_set_threads(&self, lane: Lane, threads: usize) {
        self.inspection.threads[lane as usize].store(threads as u64, Relaxed);
    }

    pub(crate) fn inspection_queue_entered(&self, lane: Lane) {
        self.inspection.queue_depth[lane as usize].fetch_add(1, Relaxed);
    }

    pub(crate) fn inspection_queue_left(&self, lane: Lane) {
        self.inspection.queue_depth[lane as usize].fetch_sub(1, Relaxed);
    }

    /// A thread of `lane` taken after `waited` (zero when one was free).
    pub(crate) fn inspection_slot_taken(&self, lane: Lane, waited: Duration) {
        self.inspection.in_flight[lane as usize].fetch_add(1, Relaxed);
        self.inspection.wait[lane as usize].observe(waited);
    }

    pub(crate) fn inspection_slot_released(&self, lane: Lane) {
        self.inspection.in_flight[lane as usize].fetch_sub(1, Relaxed);
    }

    /// A request that got no thread of `lane`, and what was done with it.
    pub(crate) fn inspection_rejected(&self, lane: Lane, reason: Reason, action: Action) {
        self.inspection.rejected[lane as usize][reason as usize][action as usize].fetch_add(1, Relaxed);
    }

    /// Record one finished request: its decision + total handling latency. Pure side effect.
    pub fn record(&self, outcome: Outcome, elapsed: Duration) {
        self.requests[outcome as usize].fetch_add(1, Relaxed);

        let secs = elapsed.as_secs_f64();
        let mut i = 0;
        while i < BUCKETS_SECONDS.len() && secs > BUCKETS_SECONDS[i] {
            i += 1;
        }
        if i < BUCKETS_SECONDS.len() {
            self.hist_buckets[i].fetch_add(1, Relaxed);
        }
        self.hist_count.fetch_add(1, Relaxed);
        self.hist_sum_nanos.fetch_add(elapsed.as_nanos() as u64, Relaxed);
    }

    /// Serialize the current snapshot in Prometheus text exposition format. This is the
    /// Prometheus-specific exporter; the counters above are exporter-neutral.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1024);

        out.push_str("# HELP waf_up 1 if the WAF process is running.\n");
        out.push_str("# TYPE waf_up gauge\n");
        out.push_str("waf_up 1\n");

        out.push_str("# HELP waf_build_info Build information.\n");
        out.push_str("# TYPE waf_build_info gauge\n");
        out.push_str(&format!(
            "waf_build_info{{version=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION")
        ));

        out.push_str("# HELP waf_requests_total Total requests by final decision.\n");
        out.push_str("# TYPE waf_requests_total counter\n");
        for outcome in Outcome::ALL {
            let n = self.requests[outcome as usize].load(Relaxed);
            out.push_str(&format!("waf_requests_total{{decision=\"{}\"}} {}\n", outcome.label(), n));
        }

        out.push_str("# HELP waf_request_duration_seconds Request handling latency in seconds.\n");
        out.push_str("# TYPE waf_request_duration_seconds histogram\n");
        let mut cumulative = 0u64;
        for (i, bound) in BUCKETS_SECONDS.iter().enumerate() {
            cumulative += self.hist_buckets[i].load(Relaxed);
            out.push_str(&format!(
                "waf_request_duration_seconds_bucket{{le=\"{}\"}} {}\n",
                bound, cumulative
            ));
        }
        let count = self.hist_count.load(Relaxed);
        out.push_str(&format!(
            "waf_request_duration_seconds_bucket{{le=\"+Inf\"}} {}\n",
            count
        ));
        let sum_seconds = self.hist_sum_nanos.load(Relaxed) as f64 / 1e9;
        out.push_str(&format!("waf_request_duration_seconds_sum {}\n", sum_seconds));
        out.push_str(&format!("waf_request_duration_seconds_count {}\n", count));

        self.render_inspection(&mut out);
        self.render_body(&mut out);

        out.push_str("# HELP waf_accept_errors_total Failed accept calls on any listener of the process: one pending connection failed (connection), out of file descriptors or memory (resources), unknown (other), the listening socket is unusable (listener). All but the last are retried.\n");
        out.push_str("# TYPE waf_accept_errors_total counter\n");
        for (reason, label) in accept::REASON_LABELS.iter().enumerate() {
            let n = self.accept_errors[reason].load(Relaxed);
            out.push_str(&format!("waf_accept_errors_total{{reason=\"{label}\"}} {n}\n"));
        }
        out
    }

    fn render_body(&self, out: &mut String) {
        let b = &self.body;
        out.push_str("# HELP waf_body_budget_bytes Size of the request-body budget (0: none).\n");
        out.push_str("# TYPE waf_body_budget_bytes gauge\n");
        out.push_str(&format!("waf_body_budget_bytes {}\n", b.capacity.load(Relaxed)));
        out.push_str("# HELP waf_body_budget_in_use_bytes Request-body bytes held against the budget.\n");
        out.push_str("# TYPE waf_body_budget_in_use_bytes gauge\n");
        out.push_str(&format!("waf_body_budget_in_use_bytes {}\n", b.in_use.load(Relaxed)));
        out.push_str("# HELP waf_body_rejected_total Request bodies refused (no room in the budget or the client's share) or cut short (under the minimum rate, idle, no first byte of an h1 body, the slowest body under the pressure rate while another request waited for room): 503 / 408 when blocking (rejected), forwarded uninspected when detection-only (skipped).\n");
        out.push_str("# TYPE waf_body_rejected_total counter\n");
        for (reason, label) in REASON_LABELS.iter().enumerate() {
            for action in Action::ALL {
                let n = b.rejected[reason][action as usize].load(Relaxed);
                out.push_str(&format!(
                    "waf_body_rejected_total{{reason=\"{label}\",action=\"{}\"}} {n}\n",
                    action.label()
                ));
            }
        }
    }

    fn render_inspection(&self, out: &mut String) {
        let i = &self.inspection;
        out.push_str("# HELP waf_inspection_inline_total Requests inspected inline on an async worker.\n");
        out.push_str("# TYPE waf_inspection_inline_total counter\n");
        out.push_str(&format!("waf_inspection_inline_total {}\n", i.inline.load(Relaxed)));

        let gauges: [(&str, &str, &[AtomicU64; 2]); 3] = [
            ("waf_inspection_threads", "Inspection threads per lane.", &i.threads),
            ("waf_inspection_in_flight", "Inspections running per lane.", &i.in_flight),
            ("waf_inspection_queue_depth", "Requests waiting for an inspection thread per lane.", &i.queue_depth),
        ];
        for (name, help, values) in gauges {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n"));
            for lane in Lane::ALL {
                out.push_str(&format!("{name}{{lane=\"{}\"}} {}\n", lane.label(), values[lane as usize].load(Relaxed)));
            }
        }

        out.push_str("# HELP waf_inspection_queue_wait_seconds Wait for an inspection thread, per lane (0 when one was free).\n");
        out.push_str("# TYPE waf_inspection_queue_wait_seconds histogram\n");
        for lane in Lane::ALL {
            i.wait[lane as usize].render(out, "waf_inspection_queue_wait_seconds", &format!("lane=\"{}\"", lane.label()));
        }

        out.push_str("# HELP waf_inspection_rejected_total Requests that got no inspection thread: 503 when blocking (rejected), forwarded uninspected when detection-only (skipped).\n");
        out.push_str("# TYPE waf_inspection_rejected_total counter\n");
        for lane in Lane::ALL {
            for reason in Reason::ALL {
                for action in Action::ALL {
                    let n = i.rejected[lane as usize][reason as usize][action as usize].load(Relaxed);
                    out.push_str(&format!(
                        "waf_inspection_rejected_total{{lane=\"{}\",reason=\"{}\",action=\"{}\"}} {n}\n",
                        lane.label(),
                        reason.label(),
                        action.label()
                    ));
                }
            }
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_has_all_decision_labels_and_histogram_shape() {
        let m = Metrics::new();
        m.record(Outcome::Allowed, Duration::from_millis(2));
        m.record(Outcome::Blocked, Duration::from_micros(300));
        m.record(Outcome::RateLimited, Duration::from_secs(20)); // overflow → only +Inf

        let text = m.render();
        // Every closed-set decision label is present (even zero-valued).
        for label in ["allowed", "blocked", "rate_limited", "bad_request", "upstream_error", "internal_error", "overloaded"] {
            assert!(text.contains(&format!("decision=\"{label}\"")), "missing {label}");
        }
        assert!(text.contains("waf_requests_total{decision=\"allowed\"} 1"));
        assert!(text.contains("waf_requests_total{decision=\"bad_request\"} 0"));
        // +Inf counts every observation (3); count line matches.
        assert!(text.contains("le=\"+Inf\"} 3"));
        assert!(text.contains("waf_request_duration_seconds_count 3"));
        assert!(text.contains("waf_up 1"));
    }

    #[test]
    fn buckets_are_cumulative_and_monotonic() {
        let m = Metrics::new();
        // Three small observations all fall under 0.01s → every le>=0.01 bucket counts them.
        for _ in 0..3 {
            m.record(Outcome::Allowed, Duration::from_micros(800)); // 0.0008s
        }
        let text = m.render();
        // 0.0008 > 0.0005 but <= 0.001 → first counted bucket is le="0.001".
        assert!(text.contains("le=\"0.0005\"} 0"));
        assert!(text.contains("le=\"0.001\"} 3"));
        assert!(text.contains("le=\"0.01\"} 3"));
        assert!(text.contains("le=\"+Inf\"} 3"));
    }

    #[test]
    fn inspection_series_are_rendered_with_closed_labels() {
        let m = Metrics::new();
        m.inspection_inline();
        m.inspection_set_threads(Lane::Large, 2);
        m.inspection_slot_taken(Lane::Large, Duration::from_millis(3));
        m.inspection_rejected(Lane::Large, Reason::Timeout, Action::Rejected);
        m.inspection_rejected(Lane::Medium, Reason::QueueFull, Action::Skipped);
        m.record(Outcome::Overloaded, Duration::from_millis(1));
        let text = m.render();
        for line in [
            "waf_inspection_inline_total 1",
            "waf_inspection_threads{lane=\"large\"} 2",
            "waf_inspection_in_flight{lane=\"large\"} 1",
            "waf_inspection_queue_depth{lane=\"medium\"} 0",
            "waf_inspection_queue_wait_seconds_bucket{lane=\"large\",le=\"0.0025\"} 0",
            "waf_inspection_queue_wait_seconds_bucket{lane=\"large\",le=\"0.005\"} 1",
            "waf_inspection_queue_wait_seconds_count{lane=\"large\"} 1",
            "waf_inspection_rejected_total{lane=\"large\",reason=\"timeout\",action=\"rejected\"} 1",
            "waf_inspection_rejected_total{lane=\"medium\",reason=\"queue_full\",action=\"skipped\"} 1",
            "waf_inspection_rejected_total{lane=\"large\",reason=\"queue_full\",action=\"rejected\"} 0",
            "waf_requests_total{decision=\"overloaded\"} 1",
        ] {
            assert!(text.lines().any(|l| l == line), "missing: {line}");
        }
    }

    #[test]
    fn body_budget_series_are_rendered_with_closed_labels() {
        let m = Metrics::new();
        m.body_budget_set_capacity(1000);
        m.body_budget_in_use_add(300);
        m.body_budget_in_use_sub(100);
        m.body_rejected(0, Action::Rejected);
        m.body_rejected(3, Action::Skipped);
        let text = m.render();
        for line in [
            "waf_body_budget_bytes 1000",
            "waf_body_budget_in_use_bytes 200",
            "waf_body_rejected_total{reason=\"budget\",action=\"rejected\"} 1",
            "waf_body_rejected_total{reason=\"idle\",action=\"skipped\"} 1",
            "waf_body_rejected_total{reason=\"client_share\",action=\"rejected\"} 0",
            "waf_body_rejected_total{reason=\"min_rate\",action=\"skipped\"} 0",
            "waf_body_rejected_total{reason=\"first_byte\",action=\"rejected\"} 0",
            "waf_body_rejected_total{reason=\"pressure\",action=\"skipped\"} 0",
        ] {
            assert!(text.lines().any(|l| l == line), "missing: {line}");
        }
    }
}
