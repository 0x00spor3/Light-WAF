// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The process's limit on open files. Each connection takes a descriptor, and so does each
//! connection to the backend, while the soft limit is often 1024 only for the sake of programs
//! that use `select(2)`. The WAF does not (tokio uses epoll or kqueue), and it starts no child
//! process that would inherit the limit, so it takes all that the hard limit allows.

/// Raise the soft limit on open files to the hard limit, and log both. A failure is logged and is
/// not fatal. For the binaries only (an embedder's limits are its own); does nothing on Windows,
/// which has no such limit on sockets.
#[doc(hidden)]
pub fn raise_nofile_limit() {
    #[cfg(unix)]
    {
        use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
        let show = |limit: Option<u64>| limit.map_or_else(|| "unlimited".to_string(), |n| n.to_string());

        let before = getrlimit(Resource::Nofile);
        let hard = before.maximum;
        if before.current == hard {
            tracing::info!(soft = %show(hard), hard = %show(hard), "open file limit already at the hard limit");
            return;
        }
        match setrlimit(Resource::Nofile, Rlimit { current: hard, maximum: hard }) {
            Ok(()) => tracing::info!(
                soft_before = %show(before.current),
                soft = %show(getrlimit(Resource::Nofile).current),
                hard = %show(hard),
                "open file limit raised to the hard limit"
            ),
            Err(e) => tracing::warn!(
                soft = %show(before.current),
                hard = %show(hard),
                error = %e,
                "cannot raise the open file limit; keeping the soft limit"
            ),
        }
    }
}
