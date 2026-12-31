// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// The live change stream (SSE), one connection for the whole app. It is open while something on screen
// listens, so that a tab on another page does not hold a connection: over HTTP/1.1 a browser has six.
//
// A fetch-based reader, not the native EventSource, so that it works in both auth modes: it can send the
// bearer header (token mode) and the session cookie, without a token in the URL.

import { useEffect, useRef, useSyncExternalStore } from "react";
import { authHeaders, clearToken } from "./api";
import { checkConnection, noteSignedOut, onRecover } from "./connection";

/// The server sends a keep-alive every 15 s: after three missing ones the connection is dead, even if
/// nothing closed it.
const SILENCE_MS = 45_000;
const MIN_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 15_000;
/// A connection that lasted this long was a good one: reconnect without backing off.
const STABLE_MS = 10_000;
/// Keep the connection this long without listeners: the next page may want it.
const LINGER_MS = 1_000;

/// Receives the kind of a notice, or null after a reconnection: notices may have been missed.
type Listener = (kind: string | null) => void;

const listeners = new Set<Listener>();
const subscribers = new Set<() => void>();
let connected = false;
let close: (() => void) | null = null;
let linger: ReturnType<typeof setTimeout> | undefined;

function setConnected(value: boolean): void {
  if (connected === value) return;
  connected = value;
  for (const notify of subscribers) notify();
}

function emit(kind: string | null): void {
  for (const listener of [...listeners]) listener(kind);
}

function open(): () => void {
  let closed = false;
  let connecting = false;
  let ctrl = new AbortController();
  let retry: ReturnType<typeof setTimeout> | undefined;
  let backoff = MIN_BACKOFF_MS;
  let wasConnected = false;

  /// Read the stream until it ends. Returns false if the caller is not signed in.
  async function read(): Promise<boolean> {
    let silence: ReturnType<typeof setTimeout> | undefined;
    const heard = () => {
      clearTimeout(silence);
      silence = setTimeout(() => ctrl.abort(), SILENCE_MS);
    };
    try {
      heard();
      const res = await fetch("/api/stream", {
        headers: { ...authHeaders(), Accept: "text/event-stream" },
        credentials: "include",
        signal: ctrl.signal,
      });
      if (res.status === 401) return false;
      if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done || closed) return true;
        heard();
        // Connected once bytes arrive, not at the headers: a proxy that buffers sends those alone.
        if (!connected) {
          setConnected(true);
          if (wasConnected) emit(null);
          wasConnected = true;
        }
        buf += decoder.decode(value, { stream: true });
        let sep: number;
        // SSE frames are separated by a blank line.
        while ((sep = buf.indexOf("\n\n")) !== -1) {
          const frame = buf.slice(0, sep);
          buf = buf.slice(sep + 2);
          for (const line of frame.split("\n")) {
            if (line.startsWith("event:")) emit(line.slice(6).trim());
          }
        }
      }
    } finally {
      clearTimeout(silence);
    }
  }

  async function connect(): Promise<void> {
    clearTimeout(retry);
    if (closed || connecting) return;
    connecting = true;
    ctrl = new AbortController();
    const startedAt = Date.now();
    const signedIn = await read().catch(() => true);
    connecting = false;
    if (closed) return;
    setConnected(false);
    if (!signedIn) {
      clearToken();
      noteSignedOut(); // no retry: `onRecover` connects again
      return;
    }
    void checkConnection();
    if (Date.now() - startedAt > STABLE_MS) backoff = MIN_BACKOFF_MS;
    retry = setTimeout(() => void connect(), backoff);
    backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
  }

  const stopWaiting = onRecover(() => {
    backoff = MIN_BACKOFF_MS;
    void connect();
  });
  void connect();

  return () => {
    closed = true;
    stopWaiting();
    clearTimeout(retry);
    ctrl.abort();
    setConnected(false);
  };
}

/// Close the connection now (sign-out): the next listener opens it as whoever is signed in then.
export function closeStream(): void {
  clearTimeout(linger);
  close?.();
  close = null;
}

function subscribe(listener: Listener): () => void {
  clearTimeout(linger);
  listeners.add(listener);
  close ??= open();
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) linger = setTimeout(closeStream, LINGER_MS);
  };
}

/// Run `onNotice` when a notice of `kind` ("events" | "alerts") arrives, and when notices may have been
/// missed. Coalesces bursts: at most one call per `debounceMs`, so a flood of ingests under load causes a
/// single refresh rather than a storm. `onNotice` may change freely (read via a ref).
export function useLiveStream(kind: string, onNotice: () => void, debounceMs = 400): void {
  const cb = useRef(onNotice);
  cb.current = onNotice;

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const stop = subscribe((k) => {
      if ((k !== null && k !== kind) || timer !== null) return;
      timer = setTimeout(() => {
        timer = null;
        cb.current();
      }, debounceMs);
    });
    return () => {
      stop();
      if (timer !== null) clearTimeout(timer);
    };
  }, [kind, debounceMs]);
}

/// Whether the live stream is connected right now.
export function useStreamConnected(): boolean {
  return useSyncExternalStore(
    (notify) => {
      subscribers.add(notify);
      return () => void subscribers.delete(notify);
    },
    () => connected,
  );
}
