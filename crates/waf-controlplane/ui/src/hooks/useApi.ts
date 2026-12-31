// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef, useState } from "react";
import { describeError, UnauthorizedError, type Failure } from "../api";
import { noteSignedIn, noteSignedOut, onRecover } from "../connection";

/// Data from the control plane, in one of the states of docs/redesign/UX.md 7.1: loading, failed (nothing
/// to show), or loaded, and then either fresh or stale.
export interface AsyncState<T> {
  data: T | null;
  /// Nothing to show yet.
  loading: boolean;
  /// The load failed and there is nothing to show.
  error: Failure | null;
  /// `data` is on screen, but the last refresh failed or is overdue. `reason` is null when it is only
  /// overdue: no answer yet.
  stale: { reason: Failure | null } | null;
  /// Epoch-ms of the load that `data` comes from, or null while there is none.
  lastUpdated: number | null;
  /// Epoch-ms of the next automatic refresh; null while one is running, or when there is none.
  nextTryAt: number | null;
  /// A request is running.
  busy: boolean;
  /// Whether it refreshes by itself.
  polled: boolean;
  /// Load again now, whatever is running: after a change made here, or on the reader's request.
  reload: () => void;
  /// Load again, after the running request if there is one: for notices from the live stream.
  refresh: () => void;
}

export interface UseApiOptions {
  /// Refresh every `pollMs` milliseconds, except while the tab is hidden, and at once when it is shown
  /// again.
  pollMs?: number;
}

interface Snapshot<T> {
  /// The fetcher the rest belongs to; another one means that `deps` changed.
  source: unknown;
  data: T | null;
  failure: Failure | null;
  lastUpdated: number | null;
  nextTryAt: number | null;
  busy: boolean;
  overdue: boolean;
}

/// How long a tab that is shown again may take to refresh before its data is called overdue.
const WAKE_GRACE_MS = 3_000;

/// Load data on mount and when `deps` change; with `options.pollMs`, keep it up to date. A failed refresh
/// keeps the data and says so in `stale`: it is never swallowed. One request runs at a time, and an answer
/// to a request that was replaced (other `deps`, or a `reload`) is dropped. `fetcher` must pass its signal on:
/// a request nobody waits for would keep one of the browser's six connections, and enough of them would
/// make the control plane look unreachable.
export function useApi<T>(
  fetcher: (cancel: AbortSignal) => Promise<T>,
  deps: unknown[] = [],
  options: UseApiOptions = {},
): AsyncState<T> {
  const { pollMs } = options;
  const [snap, setSnap] = useState<Snapshot<T>>({
    source: null,
    data: null,
    failure: null,
    lastUpdated: null,
    nextTryAt: null,
    busy: true,
    overdue: false,
  });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const source = useCallback(fetcher, deps);
  const runRef = useRef<(replace: boolean) => void>(() => {});

  useEffect(() => {
    let request = 0; // the newest one; answers to others are dropped
    let running = false;
    let cancel = new AbortController(); // of the newest one
    let again = false;
    let failed = false;
    let lastSuccess: number | null = null;
    let nextTry: ReturnType<typeof setTimeout> | undefined;
    let overdue: ReturnType<typeof setTimeout> | undefined;

    const watchAge = (ms: number) => {
      clearTimeout(overdue);
      overdue = setTimeout(() => {
        if (!document.hidden) setSnap((s) => ({ ...s, overdue: true }));
      }, ms);
    };

    const run = (replace: boolean) => {
      if (running && !replace) {
        again = true;
        return;
      }
      const id = ++request;
      cancel.abort();
      cancel = new AbortController();
      running = true;
      again = false;
      clearTimeout(nextTry);
      setSnap((s) => ({ ...s, busy: true, nextTryAt: null }));

      const settle = (result: Partial<Snapshot<T>>) => {
        running = false;
        const nextTryAt = pollMs && !again ? Date.now() + pollMs : null;
        setSnap((s) => {
          const kept = s.source === source ? s : { ...s, data: null, lastUpdated: null, overdue: false };
          return { ...kept, ...result, source, busy: false, nextTryAt };
        });
        if (again) run(false);
        // Not in a hidden tab: `onVisible` goes on from here.
        else if (pollMs) nextTry = setTimeout(() => (document.hidden ? undefined : run(false)), pollMs);
      };
      source(cancel.signal).then(
        (data) => {
          if (id !== request) return;
          failed = false;
          lastSuccess = Date.now();
          if (pollMs) watchAge(2 * pollMs);
          settle({ data, failure: null, lastUpdated: lastSuccess, overdue: false });
          noteSignedIn();
        },
        (e: unknown) => {
          if (id !== request) return;
          failed = true;
          settle({ failure: describeError(e) });
          if (e instanceof UnauthorizedError) noteSignedOut();
        },
      );
    };
    runRef.current = run;
    run(true);

    const stopWaiting = onRecover(() => {
      if (failed || pollMs) run(false);
    });
    const onVisible = () => {
      if (document.hidden || !pollMs) return;
      if (lastSuccess !== null) watchAge(Math.max(WAKE_GRACE_MS, lastSuccess + 2 * pollMs - Date.now()));
      run(false);
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      request = -1;
      cancel.abort();
      clearTimeout(nextTry);
      clearTimeout(overdue);
      stopWaiting();
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [source, pollMs]);

  const reload = useCallback(() => runRef.current(true), []);
  const refresh = useCallback(() => runRef.current(false), []);

  const current = snap.source === source;
  const loaded = current && snap.lastUpdated !== null;
  return {
    data: snap.data,
    loading: !loaded && !(current && snap.failure),
    error: current && !loaded ? snap.failure : null,
    stale: loaded && (snap.failure || snap.overdue) ? { reason: snap.failure } : null,
    lastUpdated: loaded ? snap.lastUpdated : null,
    nextTryAt: snap.nextTryAt,
    busy: snap.busy,
    polled: pollMs !== undefined,
    reload,
    refresh,
  };
}
