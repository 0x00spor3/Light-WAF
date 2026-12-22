// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! What to do when `accept` fails.
//!
//! `accept` fails for reasons that say nothing about the listener: the process is out of file
//! descriptors, or one pending connection went away. Treating such an error as fatal let any
//! client stop the proxy by holding as many connections as the process has descriptors. So a
//! listener gives up only on the few errors that mean the socket itself cannot accept any more;
//! every other error, unknown ones included, is retried by an [`AcceptGate`].
//!
//! - An error of **one connection** is retried at once: `accept` has already taken that connection
//!   off the queue. After [`IMMEDIATE_RETRIES`] in a row it is paced like the others, so an error
//!   that keeps coming cannot spin.
//! - **Out of resources**, or **unknown**: a pause of [`PAUSE`], then a new attempt. On such an
//!   error the pending connection stays queued in the kernel and the listener stays readable, so
//!   without the pause the loop would take a whole CPU until a descriptor is freed.
//!
//! The pause is an ordinary timer in the accept task: connections already open run in their own
//! tasks, and dropping the future (a shutdown) ends it.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use tracing::{error, warn};

use crate::metrics::Metrics;

/// The pause before a new attempt. It bounds both costs: 20 attempts a second while nothing can be
/// accepted, and at most this much added wait for a queued client once a descriptor is free. After
/// a success there is no pause, so a queue is then drained at full speed.
const PAUSE: Duration = Duration::from_millis(50);

/// Errors of single connections retried in a row without a pause.
const IMMEDIATE_RETRIES: u32 = 16;

/// At most one log line per listener in this time; it carries the number of errors since the last.
const LOG_EVERY: Duration = Duration::from_secs(10);

/// Why an `accept` failed. The discriminant indexes the metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    /// The pending connection failed, not the listener.
    Connection = 0,
    /// Out of file descriptors, socket buffers or memory.
    Resources = 1,
    /// Not known: retried like `Resources`.
    Other = 2,
    /// The listening socket is unusable: the only reason not to retry.
    Listener = 3,
}

/// The `reason` label of `waf_accept_errors_total`, indexed by the discriminants above.
pub(crate) const REASON_LABELS: [&str; 4] = ["connection", "resources", "other", "listener"];

impl Reason {
    fn label(self) -> &'static str {
        REASON_LABELS[self as usize]
    }
}

pub(crate) fn classify(e: &io::Error) -> Reason {
    if let Some(reason) = e.raw_os_error().and_then(classify_os) {
        return reason;
    }
    match e.kind() {
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted => {
            Reason::Connection
        }
        io::ErrorKind::OutOfMemory => Reason::Resources,
        _ => Reason::Other,
    }
}

#[cfg(unix)]
fn classify_os(raw: i32) -> Option<Reason> {
    use rustix::io::Errno;
    // accept(2), "Error handling": Linux passes pending network errors of the new connection as
    // errors of `accept`, to be retried like EAGAIN. EOPNOTSUPP is one of them.
    const CONNECTION: &[Errno] = &[
        Errno::CONNABORTED,
        Errno::CONNRESET,
        Errno::PROTO,
        Errno::INTR,
        Errno::NETDOWN,
        Errno::NETUNREACH,
        Errno::NOPROTOOPT,
        Errno::HOSTDOWN,
        Errno::HOSTUNREACH,
        Errno::OPNOTSUPP,
        #[cfg(target_os = "linux")]
        Errno::NONET,
    ];
    // ENOSPC: the accepted socket could not be registered with epoll (max_user_watches).
    const RESOURCES: &[Errno] = &[Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM, Errno::NOSPC];
    const LISTENER: &[Errno] = &[Errno::BADF, Errno::INVAL, Errno::NOTSOCK];

    // Compared as numbers: `Errno::from_raw_os_error` panics on a value outside the errno range.
    let among = |codes: &[Errno]| codes.iter().any(|code| code.raw_os_error() == raw);
    if among(CONNECTION) {
        Some(Reason::Connection)
    } else if among(RESOURCES) {
        Some(Reason::Resources)
    } else if among(LISTENER) {
        Some(Reason::Listener)
    } else {
        None
    }
}

#[cfg(windows)]
fn classify_os(raw: i32) -> Option<Reason> {
    // Winsock error codes, from the documentation of `accept` and `WSAGetLastError`.
    match raw {
        // WSAEINTR, WSAENETDOWN, WSAENETUNREACH, WSAENETRESET, WSAECONNABORTED, WSAECONNRESET,
        // WSAEHOSTDOWN, WSAEHOSTUNREACH.
        10004 | 10050 | 10051 | 10052 | 10053 | 10054 | 10064 | 10065 => Some(Reason::Connection),
        // WSA_NOT_ENOUGH_MEMORY, WSAEMFILE, WSAENOBUFS, WSAEPROCLIM.
        8 | 10024 | 10055 | 10067 => Some(Reason::Resources),
        // WSAEBADF, WSAEINVAL (not listening), WSAENOTSOCK, WSAEOPNOTSUPP (not a stream socket:
        // Windows does not use it for a pending connection).
        10009 | 10022 | 10038 | 10045 => Some(Reason::Listener),
        _ => None,
    }
}

#[cfg(not(any(unix, windows)))]
fn classify_os(_raw: i32) -> Option<Reason> {
    None
}

/// Runs the `accept` of one listener, retrying what can be retried. Public only so that the health
/// listener of `waf-enterprise` shares it (`Proxy::accept_gate`, hidden): not part of the API.
pub struct AcceptGate {
    /// Which listener, for the log.
    listener: &'static str,
    metrics: Arc<Metrics>,
    /// Errors of single connections in a row.
    in_a_row: u32,
    /// Errors not logged yet, and when the last line was written.
    unlogged: u64,
    last_log: Option<Instant>,
}

impl AcceptGate {
    pub(crate) fn new(listener: &'static str, metrics: Arc<Metrics>) -> Self {
        Self { listener, metrics, in_a_row: 0, unlogged: 0, last_log: None }
    }

    /// The next connection. An error means the listener is unusable: do not call this again.
    /// Dropping the future loses no connection: it holds none between two polls.
    pub async fn next<T, F, Fut>(&mut self, mut accept: F) -> io::Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = io::Result<T>>,
    {
        loop {
            let e = match accept().await {
                Ok(conn) => {
                    self.in_a_row = 0;
                    return Ok(conn);
                }
                Err(e) => e,
            };
            let reason = classify(&e);
            self.metrics.accept_error(reason);
            if reason == Reason::Listener {
                error!(listener = self.listener, error = %e, "listening socket unusable; no more connections are accepted");
                return Err(e);
            }
            self.log(reason, &e);
            if reason == Reason::Connection && self.in_a_row < IMMEDIATE_RETRIES {
                self.in_a_row += 1;
                continue;
            }
            tokio::time::sleep(PAUSE).await;
        }
    }

    /// One line at the first error, then at most one every `LOG_EVERY`: a client can cause these
    /// errors at will, and must not be able to flood the log. Returns whether it wrote one.
    fn log(&mut self, reason: Reason, e: &io::Error) -> bool {
        self.unlogged += 1;
        if self.last_log.is_some_and(|t| t.elapsed() < LOG_EVERY) {
            return false;
        }
        warn!(
            listener = self.listener,
            reason = reason.label(),
            error = %e,
            errors = self.unlogged,
            "cannot accept connections; retrying"
        );
        self.unlogged = 0;
        self.last_log = Some(Instant::now());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(raw: i32) -> io::Error {
        io::Error::from_raw_os_error(raw)
    }

    #[cfg(unix)]
    mod codes {
        use rustix::io::Errno;
        pub const CONNECTION: &[i32] = &[
            Errno::CONNABORTED.raw_os_error(),
            Errno::CONNRESET.raw_os_error(),
            Errno::PROTO.raw_os_error(),
            Errno::NETDOWN.raw_os_error(),
            Errno::NETUNREACH.raw_os_error(),
            Errno::NOPROTOOPT.raw_os_error(),
            Errno::HOSTDOWN.raw_os_error(),
            Errno::HOSTUNREACH.raw_os_error(),
            Errno::OPNOTSUPP.raw_os_error(),
            #[cfg(target_os = "linux")]
            Errno::NONET.raw_os_error(),
        ];
        pub const RESOURCES: &[i32] = &[
            Errno::MFILE.raw_os_error(),
            Errno::NFILE.raw_os_error(),
            Errno::NOBUFS.raw_os_error(),
            Errno::NOMEM.raw_os_error(),
            Errno::NOSPC.raw_os_error(),
        ];
        pub const OTHER: &[i32] = &[Errno::PERM.raw_os_error(), Errno::TIMEDOUT.raw_os_error(), 9999, 0, -1];
        pub const LISTENER: &[i32] =
            &[Errno::BADF.raw_os_error(), Errno::INVAL.raw_os_error(), Errno::NOTSOCK.raw_os_error()];
    }

    #[cfg(windows)]
    mod codes {
        pub const CONNECTION: &[i32] = &[10050, 10051, 10053, 10054, 10064, 10065];
        pub const RESOURCES: &[i32] = &[8, 10024, 10055];
        pub const OTHER: &[i32] = &[10013, 10060, 99999];
        pub const LISTENER: &[i32] = &[10009, 10022, 10038];
    }

    #[test]
    fn errors_are_classified() {
        for (codes, want) in [
            (codes::CONNECTION, Reason::Connection),
            (codes::RESOURCES, Reason::Resources),
            (codes::OTHER, Reason::Other),
            (codes::LISTENER, Reason::Listener),
        ] {
            for &raw in codes {
                assert_eq!(classify(&os(raw)), want, "{raw}: {}", os(raw));
            }
        }
        // Without an OS code: tokio's own errors, or a kind.
        assert_eq!(classify(&io::Error::other("driver gone")), Reason::Other);
        assert_eq!(classify(&io::ErrorKind::ConnectionAborted.into()), Reason::Connection);
        // Only an OS code condemns the listener.
        assert_eq!(classify(&io::ErrorKind::InvalidInput.into()), Reason::Other);
    }

    fn gate() -> (AcceptGate, Arc<Metrics>) {
        let metrics = Arc::new(Metrics::new());
        (AcceptGate::new("test", Arc::clone(&metrics)), metrics)
    }

    /// Fails `errors` times with `raw`, then accepts. Returns the (paused-clock) time it took.
    async fn time_to_accept(gate: &mut AcceptGate, raw: i32, errors: u32) -> Duration {
        let start = Instant::now();
        let mut left = errors;
        gate.next(|| {
            let fail = left > 0;
            left = left.saturating_sub(1);
            async move { if fail { Err(os(raw)) } else { Ok(()) } }
        })
        .await
        .unwrap();
        start.elapsed()
    }

    /// A timer fires on the next millisecond, so each pause may last up to 1 ms more.
    fn assert_pauses(took: Duration, pauses: u32) {
        assert!(took >= PAUSE * pauses && took <= (PAUSE + Duration::from_millis(1)) * pauses, "{took:?}, wanted {pauses} pauses");
    }

    #[tokio::test(start_paused = true)]
    async fn resource_and_unknown_errors_pause_before_each_retry() {
        for raw in [codes::RESOURCES[0], codes::OTHER[0]] {
            let (mut gate, _) = gate();
            assert_pauses(time_to_accept(&mut gate, raw, 3).await, 3);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connection_errors_retry_at_once_but_cannot_spin() {
        let (mut gate, _) = gate();
        assert_pauses(time_to_accept(&mut gate, codes::CONNECTION[0], IMMEDIATE_RETRIES).await, 0);
        // The success above gave the immediate retries back.
        assert_pauses(time_to_accept(&mut gate, codes::CONNECTION[0], IMMEDIATE_RETRIES + 5).await, 5);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unusable_listener_is_not_retried() {
        for &raw in codes::LISTENER {
            let (mut gate, metrics) = gate();
            let mut calls = 0;
            let result = gate
                .next(|| {
                    calls += 1;
                    async move { Err::<(), _>(os(raw)) }
                })
                .await;
            assert_eq!(result.unwrap_err().raw_os_error(), Some(raw));
            assert_eq!(calls, 1);
            assert!(metrics.render().contains("waf_accept_errors_total{reason=\"listener\"} 1"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_pause_does_not_delay_a_shutdown() {
        let (mut gate, _) = gate();
        let start = Instant::now();
        tokio::select! {
            _ = gate.next(|| async { Err::<(), _>(os(codes::RESOURCES[0])) }) => unreachable!(),
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
        assert!(start.elapsed() < PAUSE);
    }

    #[tokio::test(start_paused = true)]
    async fn the_log_is_rate_limited_and_counts_every_error() {
        let (mut gate, metrics) = gate();
        let e = os(codes::RESOURCES[0]);
        assert!(gate.log(Reason::Resources, &e), "the first error is logged");
        for _ in 0..500 {
            assert!(!gate.log(Reason::Resources, &e));
        }
        assert_eq!(gate.unlogged, 500);
        tokio::time::advance(LOG_EVERY).await;
        assert!(gate.log(Reason::Resources, &e));
        assert_eq!(gate.unlogged, 0);

        time_to_accept(&mut gate, codes::RESOURCES[0], 7).await;
        assert!(metrics.render().contains("waf_accept_errors_total{reason=\"resources\"} 7"));
    }
}
