// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! How much request-body memory the process holds, and how long a body may take (`[limits]`).
//!
//! A request body is read whole before it is inspected, up to `max_body_size`. Without a bound
//! across requests the memory was `connections x h2 streams x max_body_size`: one client with 32
//! h2 connections could make the proxy hold 6 GiB and be killed by the OOM killer. So:
//!
//! - **budget**: a semaphore weighted in bytes, shared by every request of the process. A body is
//!   charged for the bytes it has received. An h1 body is also charged, before each read, the
//!   largest chunk that read can hand over (`read_cap::READ_CAP`): hyper reads an h1 body from
//!   the socket only when asked, so a request that waits for room holds nothing it has not paid
//!   for (the rest of its data stays in the kernel's socket buffer). An h2 body is charged after
//!   each frame, with no credit: h2 frames reach the process's memory within the flow-control
//!   window whether they are read or not, so a credit would only reserve budget for bytes that may
//!   never come (AUDIT-MEM D1). The charge lives as long as the body:
//!   while it waits for an inspection lane and while it is forwarded. A request waits at most
//!   `body_budget_wait_ms` in total, then is refused (the caller's policy: 503 when blocking,
//!   streamed through uninspected when detection-only).
//! - **per-client share** (off by default): the bytes one resolved client may hold, an IPv6
//!   client counted by its /64; over it a request is refused at once, without waiting, since its
//!   own client is what fills it.
//! - **pace**: once `body_min_rate_grace_ms` has passed, the body must have arrived at an
//!   average of `body_min_rate_bytes_per_s` since it started, and no two frames may be more than
//!   `body_idle_timeout_ms` apart; the first byte of an h1 body must come within
//!   `body_first_byte_timeout_ms`, so a request head alone holds its read credit only briefly.
//!   Without a pace, a client that sent most of a body and stopped held its share of the budget
//!   for ever, for free; with it, holding the budget with bodies costs an upload bandwidth of
//!   about `budget x rate / max_body_size`. Time spent waiting for the budget does not count
//!   against the client.
//! - **pressure**: while a request waits for room, the body that holds budget at the lowest
//!   average rate is cut if that rate is under `body_pressure_min_rate_bytes_per_s` and its grace
//!   period is over, one at a time, until what the waiters want fits. A body still being read is
//!   in a register of holders (`Holder`, atomics only; the register's lock is taken to join, to
//!   leave and to pick a victim, never across IO); a body read whole (waiting for a lane, being
//!   inspected or forwarded) has left it and is never cut. Without pressure only the minimum rate
//!   applies, so a slow legitimate client is cut only when its slowness is what keeps another
//!   request out; holding the budget full against waiters then costs about
//!   `budget x pressure_rate / max_body_size`.
//!
//! A request without a body (`GET`, `HEAD`, an h2 request whose headers end the stream) touches
//! none of this.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tracing::info;
use waf_core::LimitsConfig;

use crate::metrics::Metrics;

/// The automatic budget when no container limit is found, and its ceiling when one is.
pub(crate) const DEFAULT_BUDGET_BYTES: usize = 256 * 1024 * 1024;

/// Charged before each frame of an h2 body is read: nothing. h2 hands over DATA frames that are
/// already in the process's memory (hyper's h2 receive buffer, within the flow-control window),
/// so a body is charged for each frame once it has it.
pub(crate) const FRAME_CREDIT_H2: usize = 0;

/// Charged before each chunk of an h1 body is read: the most one read of the connection hands
/// over (`read_cap::READ_CAP`), so no chunk is larger than what was paid for before reading it.
pub(crate) const FRAME_CREDIT_H1: usize = crate::read_cap::READ_CAP;

/// Below this many whole bodies (`budget / max_body_size`) the log warns: few large uploads fit
/// at once, and the next ones wait, then get 503.
pub(crate) const FEW_WHOLE_BODIES: usize = 16;

/// Under pressure, the register of holders is scanned for a victim at most this often: a waiter
/// looks again on each tick of its wait, and a victim needs a little time to release its room.
pub(crate) const PRESSURE_SCAN_EVERY: Duration = Duration::from_millis(50);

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
    /// No byte of an h1 body within `body_first_byte_timeout_ms`.
    FirstByte = 4,
    /// The slowest body under `body_pressure_min_rate_bytes_per_s` while another request waited
    /// for room in the budget.
    Pressure = 5,
}

/// The `reason` label of `waf_body_rejected_total`, indexed by the discriminants above.
pub(crate) const REASON_LABELS: [&str; 6] = ["budget", "client_share", "min_rate", "idle", "first_byte", "pressure"];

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

/// How many whole bodies of `max_body_size` the budget holds at once; `None` with no budget.
pub(crate) fn whole_bodies(budget: usize, max_body_size: usize) -> Option<usize> {
    (budget > 0).then(|| budget / max_body_size.max(1))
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
    if (l.body_min_rate_bytes_per_s != 0 || l.body_pressure_min_rate_bytes_per_s != 0) && l.body_min_rate_grace_ms == 0 {
        return Err(
            "limits.body_min_rate_grace_ms must be >= 1 when body_min_rate_bytes_per_s or body_pressure_min_rate_bytes_per_s is set (a body has received nothing when it starts)"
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
    /// The longest wait for the first byte of an h1 body; `None` = none (h2, or `0`).
    first_byte: Option<Duration>,
    /// Bytes per second a body must keep while the budget is under pressure; 0 = no cut.
    pressure_rate: u64,
}

impl Pace {
    pub(crate) fn from_limits(l: &LimitsConfig) -> Self {
        Self {
            min_rate: l.body_min_rate_bytes_per_s,
            grace: Duration::from_millis(l.body_min_rate_grace_ms),
            idle: (l.body_idle_timeout_ms > 0).then(|| Duration::from_millis(l.body_idle_timeout_ms)),
            first_byte: (l.body_first_byte_timeout_ms > 0)
                .then(|| Duration::from_millis(l.body_first_byte_timeout_ms)),
            pressure_rate: l.body_pressure_min_rate_bytes_per_s,
        }
    }

    /// The same pace without the first-byte deadline: for an h2 body, which is charged nothing
    /// before its first frame, so a stream that has sent nothing holds no budget.
    pub(crate) fn without_first_byte(self) -> Self {
        Self { first_byte: None, ..self }
    }

    /// No time limit.
    #[cfg(test)]
    pub(crate) fn off() -> Self {
        Self { min_rate: 0, grace: Duration::ZERO, idle: None, first_byte: None, pressure_rate: 0 }
    }

    /// When the next frame must have arrived, and what is broken if it has not. `start` is when
    /// the body started (moved forward by the time spent waiting for the budget), `last` the
    /// last frame, `received` the bytes so far. At the rate deadline, `received` stops being
    /// enough: `received / min_rate` seconds after the start, and never before the grace period.
    /// Until the first byte, the first-byte deadline applies too. The earliest one wins.
    pub(crate) fn deadline(&self, start: Instant, last: Instant, received: usize) -> Option<(Instant, Stall)> {
        let rate = (self.min_rate > 0).then(|| {
            let earned = Duration::from_secs_f64(received as f64 / self.min_rate as f64);
            (start + earned.max(self.grace), Stall::MinRate)
        });
        let idle = self.idle.map(|idle| (last + idle, Stall::Idle));
        let first = self.first_byte.filter(|_| received == 0).map(|d| (start + d, Stall::FirstByte));
        [rate, idle, first].into_iter().flatten().min_by_key(|(at, _)| *at)
    }
}

// ── Budget ───────────────────────────────────────────────────────────────────

/// The process-wide budget and the per-client accounts. Process lifetime: its size is fixed at
/// startup; the per-client share and the wait come from the request's configuration snapshot.
pub(crate) struct BodyBudget {
    /// `None`: no process-wide budget.
    sem: Option<Arc<Semaphore>>,
    /// The size it was given at startup; 0 = none.
    bytes: usize,
    /// Bytes held per client IP, only while a per-client share is configured. An entry leaves
    /// when its client holds nothing, so the map is as large as the clients with a body in
    /// flight.
    clients: Mutex<HashMap<IpAddr, usize>>,
    metrics: Arc<Metrics>,
    /// The bodies being read, for the cut under pressure (`relieve`). As large as the bodies in
    /// flight that have not been read whole; only while a pressure rate is configured.
    holders: Mutex<HashMap<u64, Arc<Holder>>>,
    next_holder: AtomicU64,
    /// Bytes the requests waiting for room want, in total.
    wanted: AtomicUsize,
    /// Bytes held by the victims chosen and not released yet: room on its way.
    cutting: AtomicUsize,
    /// When the register was last scanned (`relieve`), in ns since `epoch`; `NEVER` before.
    last_scan: AtomicU64,
    /// The origin of the holders' clocks.
    epoch: Instant,
}

const NEVER: u64 = u64::MAX;

/// A body being read, as the cut under pressure sees it. Written by its own request (atomics,
/// no lock), read when a victim is picked.
pub(crate) struct Holder {
    id: u64,
    /// When the body started, moved forward by its waits for room (ns since the budget's epoch).
    start: AtomicU64,
    /// Bytes received.
    received: AtomicUsize,
    /// Bytes of the process-wide budget held.
    held: AtomicUsize,
    /// Waiting for room itself: never a victim then (the wait is the proxy's time, not its own).
    waiting: AtomicBool,
    /// Picked as a victim.
    chosen: AtomicBool,
    /// Once picked: the bytes counted for it in `BodyBudget::cutting`, until they are released.
    cut_held: AtomicUsize,
    cut: Notify,
    /// Its grace period (ns) and pressure rate (bytes/s), from its configuration snapshot.
    grace: u64,
    floor: u64,
    epoch: Instant,
}

impl Holder {
    /// Picked as a victim: the read must stop.
    pub(crate) fn is_cut(&self) -> bool {
        self.chosen.load(Relaxed)
    }

    /// Resolves once picked as a victim (at once if it already was and this was not awaited).
    pub(crate) async fn picked(&self) {
        self.cut.notified().await
    }

    /// The body's progress: its start (moved by the waits for room) and the bytes received.
    pub(crate) fn progress(&self, start: Instant, received: usize) {
        self.start.store(nanos_since(self.epoch, start), Relaxed);
        self.received.store(received, Relaxed);
    }
}

fn nanos_since(epoch: Instant, at: Instant) -> u64 {
    u64::try_from(at.saturating_duration_since(epoch).as_nanos()).unwrap_or(u64::MAX - 1)
}

impl BodyBudget {
    pub(crate) fn new(bytes: usize, metrics: Arc<Metrics>) -> Self {
        // `Semaphore::MAX_PERMITS` is `usize::MAX >> 3`: far above any real memory size.
        let bytes = bytes.min(Semaphore::MAX_PERMITS);
        metrics.body_budget_set_capacity(bytes);
        Self {
            sem: (bytes > 0).then(|| Arc::new(Semaphore::new(bytes))),
            bytes,
            clients: Mutex::new(HashMap::new()),
            metrics,
            holders: Mutex::new(HashMap::new()),
            next_holder: AtomicU64::new(0),
            wanted: AtomicUsize::new(0),
            cutting: AtomicUsize::new(0),
            last_scan: AtomicU64::new(NEVER),
            epoch: Instant::now(),
        }
    }

    /// The effective size, fixed at startup; 0 = no budget.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn clients(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        // Poisoning: the critical sections only add and subtract, they cannot leave a half state.
        self.clients.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn holders(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Holder>>> {
        // Poisoning: the critical sections insert, remove and read atomics.
        self.holders.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Called by a request waiting for room: when what the waiters want does not fit in the free
    /// room plus the room the victims already picked are releasing, pick the holder with the
    /// lowest average rate, if it is past its grace period and under its pressure rate, and tell
    /// it to stop. One victim per scan, at most one scan every `PRESSURE_SCAN_EVERY` for the whole
    /// process; O(holders) under the register's lock, which no IO is done under.
    fn relieve(&self) {
        let Some(sem) = self.sem.as_ref() else { return };
        let now = nanos_since(self.epoch, Instant::now());
        let last = self.last_scan.load(Relaxed);
        let every = PRESSURE_SCAN_EVERY.as_nanos() as u64;
        if last != NEVER && now.saturating_sub(last) < every {
            return;
        }
        if self.last_scan.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
            return;
        }
        let room = sem.available_permits().saturating_add(self.cutting.load(Relaxed));
        if self.wanted.load(Relaxed) <= room {
            return;
        }
        let holders = self.holders();
        let mut slowest: Option<(&Arc<Holder>, f64)> = None;
        for h in holders.values() {
            if h.waiting.load(Relaxed) || h.chosen.load(Relaxed) || h.held.load(Relaxed) == 0 {
                continue;
            }
            let start = h.start.load(Relaxed);
            if now < start.saturating_add(h.grace) {
                continue;
            }
            let rate = h.received.load(Relaxed) as f64 * 1e9 / now.saturating_sub(start).max(1) as f64;
            if rate < h.floor as f64 && slowest.is_none_or(|(_, r)| rate < r) {
                slowest = Some((h, rate));
            }
        }
        let Some((h, rate)) = slowest else { return };
        let held = h.held.load(Relaxed);
        h.chosen.store(true, Relaxed);
        h.cut_held.store(held, Relaxed);
        self.cutting.fetch_add(held, Relaxed);
        h.cut.notify_one();
        info!(
            rate_bytes_per_s = rate as u64,
            held = held,
            floor = h.floor,
            holders = holders.len(),
            "request-body budget under pressure: cutting the slowest body"
        );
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
    /// Its entry in the register of holders while the body is read (`watch`).
    holder: Option<Arc<Holder>>,
    listed: bool,
}

/// The account a client's bytes are counted in: its IPv4 address, or the /64 of its IPv6 address
/// (one subscriber usually gets a whole /64, so counting each /128 apart would let one client
/// hold as many shares as addresses it picks). An IPv4-mapped IPv6 address counts as the IPv4
/// one.
pub(crate) fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
    }
}

impl Charge {
    /// `client`: the client's address (as resolved) and its share; it is counted by
    /// [`client_key`].
    pub(crate) fn new(budget: Arc<BodyBudget>, client: Option<(IpAddr, usize)>, wait: Duration) -> Self {
        let client = client.map(|(ip, share)| (client_key(ip), share));
        Self { budget, permit: None, held: 0, client, client_held: 0, wait_left: wait, holder: None, listed: false }
    }

    /// Join the register of holders from `start`, so the body can be cut under pressure while it
    /// is read. Nothing without a budget or a pressure rate.
    pub(crate) fn watch(&mut self, pace: &Pace, start: Instant) -> Option<Arc<Holder>> {
        if self.budget.sem.is_none() || pace.pressure_rate == 0 {
            return None;
        }
        let b = &self.budget;
        let id = b.next_holder.fetch_add(1, Relaxed);
        let h = Arc::new(Holder {
            id,
            start: AtomicU64::new(nanos_since(b.epoch, start)),
            received: AtomicUsize::new(0),
            held: AtomicUsize::new(self.held),
            waiting: AtomicBool::new(false),
            chosen: AtomicBool::new(false),
            cut_held: AtomicUsize::new(0),
            cut: Notify::new(),
            grace: u64::try_from(pace.grace.as_nanos()).unwrap_or(u64::MAX),
            floor: pace.pressure_rate,
            epoch: b.epoch,
        });
        b.holders().insert(id, Arc::clone(&h));
        self.holder = Some(Arc::clone(&h));
        self.listed = true;
        Some(h)
    }

    /// The body is read, whole or not: it leaves the register, so it is never cut from now on.
    /// `cut`: it stopped because it was picked; the room counted as on its way stays counted
    /// until the charge is released. Otherwise (picked as it finished), it is given back now.
    pub(crate) fn unwatch(&mut self, cut: bool) {
        self.leave_register();
        if !cut {
            self.give_back_cutting();
        }
    }

    fn leave_register(&mut self) {
        if let (true, Some(h)) = (self.listed, self.holder.as_ref()) {
            self.budget.holders().remove(&h.id);
            self.listed = false;
        }
    }

    fn give_back_cutting(&self) {
        if let Some(h) = self.holder.as_ref() {
            let n = h.cut_held.swap(0, Relaxed);
            if n > 0 {
                self.budget.cutting.fetch_sub(n, Relaxed);
            }
        }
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
                // Under pressure: while it waits, the request asks, every tick, for the slowest
                // holder to be cut (`relieve`).
                let started = Instant::now();
                let deadline = tokio::time::Instant::now() + self.wait_left;
                let budget = Arc::clone(&self.budget);
                let holder = self.holder.clone();
                budget.wanted.fetch_add(more as usize, Relaxed);
                if let Some(h) = holder.as_deref() {
                    h.waiting.store(true, Relaxed);
                }
                let acquire = Arc::clone(sem).acquire_many_owned(more);
                tokio::pin!(acquire);
                let got = loop {
                    budget.relieve();
                    let tick = (tokio::time::Instant::now() + PRESSURE_SCAN_EVERY).min(deadline);
                    tokio::select! {
                        biased;
                        r = &mut acquire => break r.ok(),
                        // Picked just before it started waiting.
                        () = picked(holder.as_deref()) => break None,
                        () = tokio::time::sleep_until(tick) => {
                            if tick >= deadline {
                                break None;
                            }
                        }
                    }
                };
                budget.wanted.fetch_sub(more as usize, Relaxed);
                if let Some(h) = holder.as_deref() {
                    h.waiting.store(false, Relaxed);
                }
                match got {
                    Some(p) => (p, started.elapsed()),
                    None => {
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
        if let Some(h) = self.holder.as_deref() {
            h.held.store(self.held, Relaxed);
        }
        self.budget.metrics.body_budget_in_use_add(more as usize);
        Ok(waited)
    }
}

async fn picked(holder: Option<&Holder>) {
    match holder {
        Some(h) => h.picked().await,
        None => std::future::pending().await,
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.leave_register();
        // The gauge before the room, so it never counts this room and its next holder at once;
        // the room before what was counted as on its way, so `relieve` never sees both missing
        // and picks one victim too many.
        if self.held > 0 {
            self.budget.metrics.body_budget_in_use_sub(self.held);
        }
        drop(self.permit.take());
        self.give_back_cutting();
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
        // The pressure rate needs the grace period too.
        assert!(validate(&l).unwrap_err().contains("grace"));
        l.body_pressure_min_rate_bytes_per_s = 0;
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

    #[test]
    fn the_first_byte_deadline_holds_only_until_the_first_byte() {
        let mut l = LimitsConfig::default();
        l.body_min_rate_bytes_per_s = 1000;
        l.body_min_rate_grace_ms = 5000;
        l.body_idle_timeout_ms = 30_000;
        l.body_first_byte_timeout_ms = 2000;
        let pace = Pace::from_limits(&l);
        let t0 = Instant::now();
        // Nothing received: the first-byte deadline is the earliest.
        assert_eq!(pace.deadline(t0, t0, 0), Some((t0 + Duration::from_secs(2), Stall::FirstByte)));
        // One byte: back to the grace period.
        assert_eq!(pace.deadline(t0, t0, 1), Some((t0 + Duration::from_secs(5), Stall::MinRate)));
        // h2 has none.
        assert_eq!(pace.without_first_byte().deadline(t0, t0, 0), Some((t0 + Duration::from_secs(5), Stall::MinRate)));
        // 0 turns it off.
        l.body_first_byte_timeout_ms = 0;
        assert_eq!(Pace::from_limits(&l).deadline(t0, t0, 0), Some((t0 + Duration::from_secs(5), Stall::MinRate)));
    }

    #[test]
    fn a_client_is_counted_by_its_ipv4_address_or_its_ipv6_64() {
        let key = |s: &str| client_key(s.parse().unwrap());
        assert_eq!(key("192.0.2.7"), key("192.0.2.7"));
        assert_ne!(key("192.0.2.7"), key("192.0.2.8"));
        // The same /64, other interface identifiers: one client.
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert_eq!(key("2001:db8:1:2::1"), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        // Another /64: another client.
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        // IPv4-mapped: the IPv4 client.
        assert_eq!(key("::ffff:192.0.2.7"), key("192.0.2.7"));
    }

    #[tokio::test]
    async fn the_share_of_an_ipv6_client_covers_its_whole_64() {
        let b = budget(1000);
        let one: IpAddr = "2001:db8::1".parse().unwrap();
        let same_64: IpAddr = "2001:db8::2".parse().unwrap();
        let other_64: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        let mut first = Charge::new(Arc::clone(&b), Some((one, 100)), Duration::from_secs(5));
        first.ensure(90).await.unwrap();
        // Another address of the same /64 is the same client: refused at once.
        let mut second = Charge::new(Arc::clone(&b), Some((same_64, 100)), Duration::from_secs(5));
        assert_eq!(second.ensure(20).await, Err(Refusal::ClientShare));
        let mut third = Charge::new(Arc::clone(&b), Some((other_64, 100)), Duration::from_secs(5));
        assert!(third.ensure(100).await.is_ok());
    }

    #[test]
    fn whole_bodies_counts_what_fits_at_once() {
        assert_eq!(whole_bodies(256 * MIB, MIB), Some(256));
        assert_eq!(whole_bodies(64 * MIB, 50 * MIB), Some(1));
        assert_eq!(whole_bodies(0, MIB), None);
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

    /// A pace whose grace is 1 ms and whose pressure rate every test body is under.
    fn pressure_pace() -> Pace {
        let mut l = LimitsConfig::default();
        l.body_min_rate_grace_ms = 1;
        l.body_pressure_min_rate_bytes_per_s = 1 << 40;
        Pace::from_limits(&l)
    }

    /// A body being read that holds `held` bytes and has received `received`.
    async fn holder(b: &Arc<BodyBudget>, pace: &Pace, held: usize, received: usize) -> (Charge, Arc<Holder>) {
        let mut c = Charge::new(Arc::clone(b), None, Duration::ZERO);
        let h = c.watch(pace, Instant::now()).expect("watched");
        c.ensure(held).await.unwrap();
        h.progress(Instant::now() - Duration::from_millis(1), received);
        (c, h)
    }

    /// As a waiter does, without the scan throttle.
    fn relieve_now(b: &BodyBudget, wanted: usize) {
        b.wanted.store(wanted, Relaxed);
        b.last_scan.store(NEVER, Relaxed);
        b.relieve();
        b.wanted.store(0, Relaxed);
    }

    #[tokio::test]
    async fn under_pressure_the_slowest_body_is_cut_one_at_a_time() {
        let b = budget(100);
        let pace = pressure_pace();
        let (_fast, fast) = holder(&b, &pace, 30, 3000).await;
        let (_slow, slow) = holder(&b, &pace, 30, 10).await;
        let (_mid, mid) = holder(&b, &pace, 30, 500).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        // No waiter, or a waiter that fits: nobody is cut.
        relieve_now(&b, 0);
        relieve_now(&b, 10);
        assert!(!fast.is_cut() && !slow.is_cut() && !mid.is_cut());
        // 20 wanted, 10 free: the slowest is cut, and only it, even if the register is scanned
        // again before it lets go: its 30 bytes are counted as on their way.
        relieve_now(&b, 20);
        assert!(slow.is_cut() && !mid.is_cut() && !fast.is_cut());
        assert_eq!(b.cutting.load(Relaxed), 30);
        relieve_now(&b, 20);
        assert!(!mid.is_cut());
        // More than that is wanted: the next slowest.
        relieve_now(&b, 50);
        assert!(mid.is_cut() && !fast.is_cut());
        // Its release gives the count back.
        drop(_slow);
        assert_eq!(b.cutting.load(Relaxed), 30);
        drop(_mid);
        assert_eq!(b.cutting.load(Relaxed), 0);
        assert_eq!(b.metrics.body_budget_in_use(), 30);
    }

    #[tokio::test]
    async fn under_pressure_no_body_in_its_grace_waiting_read_whole_or_fast_enough_is_cut() {
        let b = budget(100);
        let mut young_pace = LimitsConfig::default();
        young_pace.body_min_rate_grace_ms = 60_000;
        young_pace.body_pressure_min_rate_bytes_per_s = 1 << 40;
        let (_young, young) = holder(&b, &Pace::from_limits(&young_pace), 20, 0).await;
        let mut fast_pace = LimitsConfig::default();
        fast_pace.body_min_rate_grace_ms = 1;
        fast_pace.body_pressure_min_rate_bytes_per_s = 1;
        let (_fast, fast) = holder(&b, &Pace::from_limits(&fast_pace), 20, 1000).await;
        let pace = pressure_pace();
        let (_wait, waiting) = holder(&b, &pace, 20, 0).await;
        waiting.waiting.store(true, Relaxed);
        let (mut whole, read_whole) = holder(&b, &pace, 20, 0).await;
        whole.unwatch(false);
        tokio::time::sleep(Duration::from_millis(5)).await;
        relieve_now(&b, 100);
        assert!(!young.is_cut(), "in its grace period");
        assert!(!fast.is_cut(), "over its pressure rate");
        assert!(!waiting.is_cut(), "waiting for room itself");
        assert!(!read_whole.is_cut(), "read whole: out of the register");
        assert_eq!(b.cutting.load(Relaxed), 0);
        assert!(b.holders().len() == 3);
        drop((_young, _fast, _wait, whole));
        assert!(b.holders().is_empty(), "a charge leaves the register when dropped");
    }

    #[tokio::test]
    async fn without_a_pressure_rate_or_a_budget_nothing_is_watched() {
        let mut l = LimitsConfig::default();
        l.body_pressure_min_rate_bytes_per_s = 0;
        let b = budget(100);
        assert!(Charge::new(Arc::clone(&b), None, Duration::ZERO).watch(&Pace::from_limits(&l), Instant::now()).is_none());
        let none = budget(0);
        assert!(Charge::new(none, None, Duration::ZERO).watch(&pressure_pace(), Instant::now()).is_none());
        assert!(b.holders().is_empty());
    }

    #[tokio::test]
    async fn a_waiter_gets_the_room_of_the_body_it_had_cut() {
        let b = budget(100);
        let pace = pressure_pace();
        let (slow_charge, slow) = holder(&b, &pace, 100, 1).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        // The victim's request: lets go of its charge once told.
        let victim = tokio::spawn(async move {
            slow.picked().await;
            drop(slow_charge);
        });
        let mut waiter = Charge::new(Arc::clone(&b), None, Duration::from_secs(5));
        let started = Instant::now();
        assert!(waiter.ensure(50).await.is_ok());
        assert!(started.elapsed() < Duration::from_secs(1), "room after {:?}", started.elapsed());
        victim.await.unwrap();
        assert_eq!(b.cutting.load(Relaxed), 0);
        assert_eq!(b.wanted.load(Relaxed), 0);
    }

    /// The scan's cost, printed (`--nocapture`): it is O(holders) under the register's lock.
    #[tokio::test]
    async fn the_scan_for_a_victim_is_linear_and_cheap() {
        let pace = pressure_pace();
        for n in [100usize, 1_000, 10_000] {
            let b = budget(n * 10 + 1);
            let mut keep = Vec::with_capacity(n);
            for i in 0..n {
                keep.push(holder(&b, &pace, 10, 1000 + i).await);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
            let rounds = 20u32;
            let started = Instant::now();
            for _ in 0..rounds {
                relieve_now(&b, usize::MAX / 2);
                // Undo the pick so each round scans the same register.
                for (_, h) in &keep {
                    if h.chosen.swap(false, Relaxed) {
                        b.cutting.fetch_sub(h.cut_held.swap(0, Relaxed), Relaxed);
                    }
                }
            }
            let per_scan = started.elapsed() / rounds;
            eprintln!("scan of {n} holders: {per_scan:?}");
            assert!(per_scan < Duration::from_millis(50), "{n} holders: {per_scan:?} per scan");
        }
    }

    #[tokio::test]
    async fn no_budget_charges_nothing() {
        let b = budget(0);
        let mut c = Charge::new(Arc::clone(&b), None, Duration::ZERO);
        assert_eq!(c.ensure(usize::MAX / 2).await, Ok(Duration::ZERO));
        assert_eq!(b.metrics.body_budget_in_use(), 0);
    }
}
