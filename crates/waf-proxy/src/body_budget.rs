// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! How much request-body memory the process holds, and how long a body may take (`[limits]`).
//!
//! A request body is read whole before it is inspected, up to `max_body_size`. Without a bound
//! across requests the memory was `connections x h2 streams x max_body_size`: one client with 32
//! h2 connections could make the proxy hold 6 GiB and be killed by the OOM killer. So:
//!
//! - **budget**: a semaphore weighted in bytes, shared by every request of the process. A body is
//!   charged for the bytes it has received plus a credit of the largest frame its protocol can
//!   deliver, taken *before* the next frame is read: a request that waits for room holds nothing
//!   it has not paid for (its data stays in hyper's
//!   flow-control window, or the kernel's socket buffer). The charge lives as long as the body:
//!   while it waits for an inspection lane and while it is forwarded. A request waits at most
//!   `body_budget_wait_ms` in total, then is refused (the caller's policy: 503 when blocking,
//!   streamed through uninspected when detection-only).
//! - **per-client share** (off by default): the bytes one resolved client IP may hold; over it a
//!   request is refused at once, without waiting, since its own client is what fills it.
//! - **pace**: once `body_min_rate_grace_ms` has passed, the body must have arrived at an
//!   average of `body_min_rate_bytes_per_s` since it started, and no two frames may be more than
//!   `body_idle_timeout_ms` apart. Without it, a client that sent most of a body and stopped held
//!   its share of the budget for ever, for free; with it, holding the budget costs an upload
//!   bandwidth of about `budget x rate / max_body_size`. Time spent waiting for the budget does
//!   not count against the client.
//!
//! A request without a body (`GET`, `HEAD`, an h2 request whose headers end the stream) touches
//! none of this.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use waf_core::LimitsConfig;

use crate::metrics::Metrics;

/// The automatic budget when no container limit is found, and its ceiling when one is.
pub(crate) const DEFAULT_BUDGET_BYTES: usize = 256 * 1024 * 1024;

/// Charged before each frame of an h2 body is read: the largest DATA frame hyper accepts by
/// default (`max_frame_size`).
pub(crate) const FRAME_CREDIT_H2: usize = 16 * 1024;

/// Charged before each chunk of an h1 body is read: hyper hands over as much as its read buffer
/// holds, at most its default `max_buf_size` (8 KiB + 100 x 4 KiB). With a smaller credit, a
/// request waiting for the rest would hold an unpaid chunk of up to 400 KiB: measured, 3200 h1
/// connections then took 900 MiB against a 256 MiB budget.
pub(crate) const FRAME_CREDIT_H1: usize = 8192 + 4096 * 100;

/// A cgroup v1 limit at or above this means "no limit" (v1 reports one just under `i64::MAX`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // read only on Linux; tested everywhere
const CGROUP_V1_UNLIMITED: u64 = 1 << 60;

/// Why a body did not get room. The discriminant indexes the metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The process-wide budget stayed full for `body_budget_wait_ms`.
    Budget = 0,
    /// The client's own share is full.
    ClientShare = 1,
}

/// Why a body was cut short for being too slow. The discriminant indexes the metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stall {
    /// Its average rate fell under `body_min_rate_bytes_per_s` after the grace period.
    MinRate = 2,
    /// No frame for `body_idle_timeout_ms`.
    Idle = 3,
}

/// The `reason` label of `waf_body_rejected_total`, indexed by the discriminants above.
pub(crate) const REASON_LABELS: [&str; 4] = ["budget", "client_share", "min_rate", "idle"];

impl Refusal {
    pub(crate) fn label(self) -> &'static str {
        REASON_LABELS[self as usize]
    }
}

impl Stall {
    pub(crate) fn label(self) -> &'static str {
        REASON_LABELS[self as usize]
    }
}

// ── Sizing ───────────────────────────────────────────────────────────────────

/// Where the effective budget came from, for the startup log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// `body_budget_bytes = 0`.
    Disabled,
    /// An explicit `body_budget_bytes`.
    Configured,
    /// A quarter of the container's memory limit, capped at the default.
    ContainerLimit,
    /// No limit found (none set, not Linux, or unreadable): the default.
    Default,
}

impl Origin {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Origin::Disabled => "disabled",
            Origin::Configured => "configured",
            Origin::ContainerLimit => "container memory limit / 4",
            Origin::Default => "default",
        }
    }
}

/// The effective budget: `bytes == 0` means none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sizing {
    pub(crate) bytes: usize,
    pub(crate) origin: Origin,
    /// Raised to `max_body_size + 1`, the least that lets one whole body be read.
    pub(crate) raised: bool,
}

/// The budget for `configured` (`body_budget_bytes`) given the container's memory limit.
pub(crate) fn size_budget(configured: Option<usize>, max_body_size: usize, limit: Option<u64>) -> Sizing {
    let least = max_body_size.saturating_add(1);
    let (bytes, origin) = match (configured, limit) {
        (Some(0), _) => return Sizing { bytes: 0, origin: Origin::Disabled, raised: false },
        // Validated at load to be at least `least`.
        (Some(n), _) => (n, Origin::Configured),
        (None, Some(limit)) => {
            let quarter = usize::try_from(limit / 4).unwrap_or(usize::MAX);
            (quarter.min(DEFAULT_BUDGET_BYTES), Origin::ContainerLimit)
        }
        (None, None) => (DEFAULT_BUDGET_BYTES, Origin::Default),
    };
    if bytes < least {
        return Sizing { bytes: least, origin, raised: true };
    }
    Sizing { bytes, origin, raised: false }
}

/// The memory limit of this process's cgroup, when one is set and can be read: v2
/// `memory.max`, else v1 `memory.limit_in_bytes`. `None` for "max", an unlimited v1 value, a
/// missing or unparsable file, and every platform but Linux.
pub(crate) fn container_memory_limit() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let read = |path: String| std::fs::read_to_string(path).ok();
        for candidate in cgroup_limit_files(&own) {
            if let Some(text) = read(candidate.path) {
                return match candidate.version {
                    CgroupVersion::V2 => parse_v2_max(&text),
                    CgroupVersion::V1 => parse_v1_limit(&text),
                };
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // read only on Linux; tested everywhere
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CgroupVersion {
    V1,
    V2,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // read only on Linux; tested everywhere
#[derive(Debug, PartialEq, Eq)]
struct LimitFile {
    version: CgroupVersion,
    path: String,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // read only on Linux; tested everywhere
/// The files that hold this process's memory limit, most specific first, from
/// `/proc/self/cgroup`: the process's own cgroup, then the mount root (which is the process's own
/// cgroup inside a cgroup namespace, the default for containers).
fn cgroup_limit_files(proc_self_cgroup: &str) -> Vec<LimitFile> {
    let mut files = Vec::new();
    let join = |base: &str, dir: &str, file: &str| {
        let dir = dir.trim_end_matches('/');
        format!("{base}{dir}/{file}")
    };
    for line in proc_self_cgroup.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(id), Some(controllers), Some(path)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        if id == "0" && controllers.is_empty() {
            files.push(LimitFile { version: CgroupVersion::V2, path: join("/sys/fs/cgroup", path, "memory.max") });
            files.push(LimitFile { version: CgroupVersion::V2, path: "/sys/fs/cgroup/memory.max".into() });
        } else if controllers.split(',').any(|c| c == "memory") {
            files.push(LimitFile {
                version: CgroupVersion::V1,
                path: join("/sys/fs/cgroup/memory", path, "memory.limit_in_bytes"),
            });
            files.push(LimitFile {
                version: CgroupVersion::V1,
                path: "/sys/fs/cgroup/memory/memory.limit_in_bytes".into(),
            });
        }
    }
    files.dedup();
    files
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // read only on Linux; tested everywhere
/// cgroup v2 `memory.max`: a byte count, or `max` for none.
fn parse_v2_max(text: &str) -> Option<u64> {
    match text.trim() {
        "max" => None,
        n => n.parse().ok().filter(|v| *v > 0),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // read only on Linux; tested everywhere
/// cgroup v1 `memory.limit_in_bytes`: a byte count; a huge one means none.
fn parse_v1_limit(text: &str) -> Option<u64> {
    text.trim().parse().ok().filter(|v| *v > 0 && *v < CGROUP_V1_UNLIMITED)
}

// ── Validation ───────────────────────────────────────────────────────────────

/// The body limits that must agree with each other. Checked when the configuration is loaded
/// and again by `Proxy::bind`, for a `Config` built in code. Not a `ConfigError` variant: that
/// enum is exhaustive and public.
pub(crate) fn validate(l: &LimitsConfig) -> Result<(), String> {
    let least = l.max_body_size.saturating_add(1);
    if let Some(n) = l.body_budget_bytes {
        if n != 0 && n < least {
            return Err(format!(
                "limits.body_budget_bytes must be 0 (no budget) or at least max_body_size + 1 ({least}), got {n}"
            ));
        }
    }
    let share = l.body_budget_per_client_bytes;
    if share != 0 && share < least {
        return Err(format!(
            "limits.body_budget_per_client_bytes must be 0 (off) or at least max_body_size + 1 ({least}), got {share}"
        ));
    }
    if l.h2_max_concurrent_streams == 0 {
        return Err("limits.h2_max_concurrent_streams must be >= 1".into());
    }
    if l.body_min_rate_bytes_per_s != 0 && l.body_min_rate_grace_ms == 0 {
        return Err(
            "limits.body_min_rate_grace_ms must be >= 1 when body_min_rate_bytes_per_s is set (a body has received nothing when it starts)"
                .into(),
        );
    }
    Ok(())
}

// ── Pace ─────────────────────────────────────────────────────────────────────

/// The time limits on one body, from `[limits]` (they follow a reload).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pace {
    /// Bytes per second; 0 = none.
    min_rate: u64,
    grace: Duration,
    idle: Option<Duration>,
}

impl Pace {
    pub(crate) fn from_limits(l: &LimitsConfig) -> Self {
        Self {
            min_rate: l.body_min_rate_bytes_per_s,
            grace: Duration::from_millis(l.body_min_rate_grace_ms),
            idle: (l.body_idle_timeout_ms > 0).then(|| Duration::from_millis(l.body_idle_timeout_ms)),
        }
    }

    /// No time limit.
    #[cfg(test)]
    pub(crate) fn off() -> Self {
        Self { min_rate: 0, grace: Duration::ZERO, idle: None }
    }

    /// When the next frame must have arrived, and what is broken if it has not. `start` is when
    /// the body started (moved forward by the time spent waiting for the budget), `last` the
    /// last frame, `received` the bytes so far. At the rate deadline, `received` stops being
    /// enough: `received / min_rate` seconds after the start, and never before the grace period.
    pub(crate) fn deadline(&self, start: Instant, last: Instant, received: usize) -> Option<(Instant, Stall)> {
        let rate = (self.min_rate > 0).then(|| {
            let earned = Duration::from_secs_f64(received as f64 / self.min_rate as f64);
            (start + earned.max(self.grace), Stall::MinRate)
        });
        let idle = self.idle.map(|idle| (last + idle, Stall::Idle));
        match (rate, idle) {
            (Some(r), Some(i)) => Some(if i.0 < r.0 { i } else { r }),
            (r, i) => r.or(i),
        }
    }
}

// ── Budget ───────────────────────────────────────────────────────────────────

/// The process-wide budget and the per-client accounts. Process lifetime: its size is fixed at
/// startup; the per-client share and the wait come from the request's configuration snapshot.
pub(crate) struct BodyBudget {
    /// `None`: no process-wide budget.
    sem: Option<Arc<Semaphore>>,
    /// Bytes held per client IP, only while a per-client share is configured. An entry leaves
    /// when its client holds nothing, so the map is as large as the clients with a body in
    /// flight.
    clients: Mutex<HashMap<IpAddr, usize>>,
    metrics: Arc<Metrics>,
}

impl BodyBudget {
    pub(crate) fn new(bytes: usize, metrics: Arc<Metrics>) -> Self {
        // `Semaphore::MAX_PERMITS` is `usize::MAX >> 3`: far above any real memory size.
        let bytes = bytes.min(Semaphore::MAX_PERMITS);
        metrics.body_budget_set_capacity(bytes);
        Self {
            sem: (bytes > 0).then(|| Arc::new(Semaphore::new(bytes))),
            clients: Mutex::new(HashMap::new()),
            metrics,
        }
    }

    fn clients(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        // Poisoning: the critical sections only add and subtract, they cannot leave a half state.
        self.clients.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// What one request holds of the budget. Released when dropped.
pub(crate) struct Charge {
    budget: Arc<BodyBudget>,
    permit: Option<OwnedSemaphorePermit>,
    /// Bytes of the process-wide budget held (`permit`'s count).
    held: usize,
    /// The client and its share, when a per-client share is configured.
    client: Option<(IpAddr, usize)>,
    client_held: usize,
    /// What is left of `body_budget_wait_ms` for this request.
    wait_left: Duration,
}

impl Charge {
    pub(crate) fn new(budget: Arc<BodyBudget>, client: Option<(IpAddr, usize)>, wait: Duration) -> Self {
        Self { budget, permit: None, held: 0, client, client_held: 0, wait_left: wait }
    }

    /// Hold at least `want` bytes. Returns how long it waited for room.
    pub(crate) async fn ensure(&mut self, want: usize) -> Result<Duration, Refusal> {
        let more_client = want.saturating_sub(self.client_held);
        if let Some((ip, share)) = self.client {
            if more_client > 0 && self.budget.clients().get(&ip).copied().unwrap_or(0) + more_client > share {
                return Err(Refusal::ClientShare);
            }
        }
        let waited = self.ensure_global(want).await?;
        if let Some((ip, share)) = self.client {
            if more_client > 0 {
                let mut clients = self.budget.clients();
                let held = clients.entry(ip).or_insert(0);
                // Another request of the same client may have taken the room while this one
                // waited for the process-wide budget.
                if *held + more_client > share {
                    if *held == 0 {
                        clients.remove(&ip);
                    }
                    return Err(Refusal::ClientShare);
                }
                *held += more_client;
                self.client_held += more_client;
            }
        }
        Ok(waited)
    }

    async fn ensure_global(&mut self, want: usize) -> Result<Duration, Refusal> {
        let Some(sem) = self.budget.sem.as_ref() else { return Ok(Duration::ZERO) };
        if want <= self.held {
            return Ok(Duration::ZERO);
        }
        // One frame at most per call, so the count always fits.
        let more = u32::try_from(want - self.held).map_err(|_| Refusal::Budget)?;
        let (permit, waited) = match Arc::clone(sem).try_acquire_many_owned(more) {
            Ok(p) => (p, Duration::ZERO),
            Err(_) => {
                let started = Instant::now();
                match tokio::time::timeout(self.wait_left, Arc::clone(sem).acquire_many_owned(more)).await {
                    Ok(Ok(p)) => (p, started.elapsed()),
                    _ => {
                        self.wait_left = Duration::ZERO;
                        return Err(Refusal::Budget);
                    }
                }
            }
        };
        self.wait_left = self.wait_left.saturating_sub(waited);
        match self.permit.as_mut() {
            Some(held) => held.merge(permit),
            None => self.permit = Some(permit),
        }
        self.held += more as usize;
        self.budget.metrics.body_budget_in_use_add(more as usize);
        Ok(waited)
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.held > 0 {
            self.budget.metrics.body_budget_in_use_sub(self.held);
        }
        if let (Some((ip, _)), true) = (self.client, self.client_held > 0) {
            let mut clients = self.budget.clients();
            if let Some(held) = clients.get_mut(&ip) {
                *held = held.saturating_sub(self.client_held);
                if *held == 0 {
                    clients.remove(&ip);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn budget(bytes: usize) -> Arc<BodyBudget> {
        Arc::new(BodyBudget::new(bytes, Arc::new(Metrics::new())))
    }

    #[test]
    fn sizing_follows_the_container_limit() {
        // Absent: a quarter of the limit, at most the default.
        assert_eq!(size_budget(None, MIB, Some(512 * MIB as u64)), Sizing { bytes: 128 * MIB, origin: Origin::ContainerLimit, raised: false });
        assert_eq!(size_budget(None, MIB, Some(8 << 30)), Sizing { bytes: DEFAULT_BUDGET_BYTES, origin: Origin::ContainerLimit, raised: false });
        assert_eq!(size_budget(None, MIB, None), Sizing { bytes: DEFAULT_BUDGET_BYTES, origin: Origin::Default, raised: false });
        // Never below one whole body.
        assert_eq!(size_budget(None, 100 * MIB, Some(64 * MIB as u64)), Sizing { bytes: 100 * MIB + 1, origin: Origin::ContainerLimit, raised: true });
        assert_eq!(size_budget(None, 300 * MIB, None), Sizing { bytes: 300 * MIB + 1, origin: Origin::Default, raised: true });
        // Explicit values are kept; 0 is off.
        assert_eq!(size_budget(Some(64 * MIB), MIB, Some(1 << 40)).bytes, 64 * MIB);
        assert_eq!(size_budget(Some(0), MIB, Some(1 << 30)), Sizing { bytes: 0, origin: Origin::Disabled, raised: false });
    }

    #[test]
    fn cgroup_files_and_values_are_read_as_documented() {
        // v2 in a cgroup namespace: the root is the process's own cgroup.
        let v2 = cgroup_limit_files("0::/\n");
        assert_eq!(v2, vec![LimitFile { version: CgroupVersion::V2, path: "/sys/fs/cgroup/memory.max".into() }]);
        // v2 without a namespace: the own cgroup first.
        let v2 = cgroup_limit_files("0::/kubepods/pod1/ctr\n");
        assert_eq!(v2[0].path, "/sys/fs/cgroup/kubepods/pod1/ctr/memory.max");
        assert_eq!(v2[1].path, "/sys/fs/cgroup/memory.max");
        // v1: the memory controller's line only.
        let v1 = cgroup_limit_files("12:cpu,cpuacct:/docker/abc\n4:memory:/docker/abc\n1:name=systemd:/x\n");
        assert_eq!(v1[0], LimitFile { version: CgroupVersion::V1, path: "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes".into() });
        assert_eq!(v1.len(), 2);
        assert!(cgroup_limit_files("").is_empty());

        assert_eq!(parse_v2_max("536870912\n"), Some(536_870_912));
        assert_eq!(parse_v2_max("max\n"), None);
        assert_eq!(parse_v2_max("garbage"), None);
        assert_eq!(parse_v1_limit("268435456\n"), Some(268_435_456));
        assert_eq!(parse_v1_limit("9223372036854771712\n"), None);
    }

    #[test]
    fn validation_refuses_what_cannot_work() {
        let mut l = LimitsConfig::default();
        assert!(validate(&l).is_ok());
        l.body_budget_bytes = Some(l.max_body_size);
        assert!(validate(&l).unwrap_err().contains("body_budget_bytes"));
        l.body_budget_bytes = Some(0);
        assert!(validate(&l).is_ok());
        l.body_budget_per_client_bytes = 10;
        assert!(validate(&l).unwrap_err().contains("per_client"));
        l.body_budget_per_client_bytes = l.max_body_size + 1;
        assert!(validate(&l).is_ok());
        l.h2_max_concurrent_streams = 0;
        assert!(validate(&l).unwrap_err().contains("h2_max_concurrent_streams"));
        l.h2_max_concurrent_streams = 1;
        l.body_min_rate_grace_ms = 0;
        assert!(validate(&l).unwrap_err().contains("grace"));
        l.body_min_rate_bytes_per_s = 0;
        assert!(validate(&l).is_ok());
    }

    #[test]
    fn the_rate_deadline_moves_with_the_bytes_and_never_before_the_grace() {
        let mut l = LimitsConfig::default();
        l.body_min_rate_bytes_per_s = 1000;
        l.body_min_rate_grace_ms = 2000;
        l.body_idle_timeout_ms = 0;
        let pace = Pace::from_limits(&l);
        let t0 = Instant::now();
        assert_eq!(pace.deadline(t0, t0, 0), Some((t0 + Duration::from_secs(2), Stall::MinRate)));
        assert_eq!(pace.deadline(t0, t0, 5000), Some((t0 + Duration::from_secs(5), Stall::MinRate)));
        l.body_idle_timeout_ms = 1000;
        let pace = Pace::from_limits(&l);
        let last = t0 + Duration::from_millis(3500);
        assert_eq!(pace.deadline(t0, last, 5000), Some((t0 + Duration::from_millis(4500), Stall::Idle)));
        assert_eq!(Pace::off().deadline(t0, t0, 0), None);
    }

    #[tokio::test]
    async fn the_budget_waits_then_refuses_and_frees_on_drop() {
        let b = budget(100);
        let mut first = Charge::new(Arc::clone(&b), None, Duration::from_millis(50));
        assert_eq!(first.ensure(80).await, Ok(Duration::ZERO));
        let mut second = Charge::new(Arc::clone(&b), None, Duration::from_millis(50));
        let started = Instant::now();
        assert_eq!(second.ensure(40).await, Err(Refusal::Budget));
        assert!(started.elapsed() >= Duration::from_millis(50));
        // The wait is per request, not per call: nothing is left of it.
        assert_eq!(second.ensure(40).await, Err(Refusal::Budget));
        drop(first);
        let mut third = Charge::new(Arc::clone(&b), None, Duration::from_millis(50));
        assert!(third.ensure(100).await.is_ok());
        assert_eq!(b.metrics.body_budget_in_use(), 100);
        drop(third);
        assert_eq!(b.metrics.body_budget_in_use(), 0);
    }

    #[tokio::test]
    async fn a_waiter_gets_the_room_released_by_another() {
        let b = budget(100);
        let mut first = Charge::new(Arc::clone(&b), None, Duration::ZERO);
        first.ensure(100).await.unwrap();
        let mut second = Charge::new(Arc::clone(&b), None, Duration::from_secs(5));
        let waiter = tokio::spawn(async move { second.ensure(60).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(first);
        assert_eq!(waiter.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn a_client_over_its_share_is_refused_at_once_and_others_pass() {
        let b = budget(1000);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let other: IpAddr = "10.0.0.2".parse().unwrap();
        let mut a1 = Charge::new(Arc::clone(&b), Some((a, 100)), Duration::from_secs(5));
        a1.ensure(90).await.unwrap();
        let mut a2 = Charge::new(Arc::clone(&b), Some((a, 100)), Duration::from_secs(5));
        let started = Instant::now();
        assert_eq!(a2.ensure(20).await, Err(Refusal::ClientShare));
        assert!(started.elapsed() < Duration::from_millis(500), "no waiting for one's own share");
        let mut o = Charge::new(Arc::clone(&b), Some((other, 100)), Duration::from_secs(5));
        assert!(o.ensure(100).await.is_ok());
        drop(a1);
        assert!(a2.ensure(20).await.is_ok());
        drop((a2, o));
        assert!(b.clients().is_empty(), "accounts leave with their last byte");
    }

    #[tokio::test]
    async fn no_budget_charges_nothing() {
        let b = budget(0);
        let mut c = Charge::new(Arc::clone(&b), None, Duration::ZERO);
        assert_eq!(c.ensure(usize::MAX / 2).await, Ok(Duration::ZERO));
        assert_eq!(b.metrics.body_budget_in_use(), 0);
    }
}
