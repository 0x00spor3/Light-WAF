// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// Whether the control plane answers at all, for the whole app. A request that gets no answer asks for a
// check, and so does the live stream when it breaks; a check also runs by itself, so that a page which
// loads its data only once notices too. The check uses the public version endpoint, which needs neither
// a session nor the database: when it answers, a failing panel has a problem of its own.

import { useSyncExternalStore } from "react";

const CHECK_MS = 15_000;
/// While the control plane does not answer.
const RECHECK_MS = 5_000;
const CHECK_TIMEOUT_MS = 10_000;

export interface Connection {
  status: "ok" | "unreachable" | "signed-out";
  /** While not "ok": when a request last succeeded (epoch ms), or null if none ever did. */
  lastSuccess: number | null;
  /** While unreachable: when the next check starts, or null while one is running. */
  nextCheckAt: number | null;
  /** The version the control plane last reported. */
  apiVersion: string | null;
}

let state: Connection = { status: "ok", lastSuccess: null, nextCheckAt: null, apiVersion: null };
let lastSuccess: number | null = null;
let running = false;
let checking = false;
let timer: ReturnType<typeof setTimeout> | undefined;
const subscribers = new Set<() => void>();
const recoveries = new Set<() => void>();

function set(patch: Partial<Connection>): void {
  state = { ...state, ...patch };
  for (const notify of subscribers) notify();
}

function recover(): void {
  set({ status: "ok", nextCheckAt: null });
  for (const run of [...recoveries]) run();
}

/// A request succeeded.
export function noteSuccess(): void {
  lastSuccess = Date.now();
  if (state.status === "unreachable") recover();
}

/// A request that needs a signed-in caller succeeded (someone signed in again, in another tab).
export function noteSignedIn(): void {
  if (state.status === "signed-out") recover();
}

/// The control plane no longer accepts the caller's session or token.
export function noteSignedOut(): void {
  if (state.status !== "signed-out") set({ status: "signed-out", lastSuccess, nextCheckAt: null });
}

/// A request got no answer: find out whether that is true of the control plane.
export function noteUnreachable(): void {
  void checkConnection();
}

/// Run `fn` when the control plane answers again, or the caller is signed in again.
export function onRecover(fn: () => void): () => void {
  recoveries.add(fn);
  return () => void recoveries.delete(fn);
}

/// A gateway in front of the control plane answers with one of these when it cannot reach it. The control
/// plane itself never does.
export function isGatewayError(status: number): boolean {
  return status === 502 || status === 503 || status === 504;
}

/// The version if the control plane answered, "unreachable", or null for an answer that says neither (a
/// login page of a proxy, say).
async function probe(): Promise<{ version: string } | "unreachable" | null> {
  let res: Response;
  try {
    res = await fetch("/api/version", { signal: AbortSignal.timeout(CHECK_TIMEOUT_MS) });
  } catch {
    return "unreachable";
  }
  if (isGatewayError(res.status)) return "unreachable";
  const body = await res.json().catch(() => null);
  return res.ok && typeof body?.version === "string" ? body : null;
}

function schedule(): void {
  clearTimeout(timer);
  const wait = state.status === "unreachable" ? RECHECK_MS : CHECK_MS;
  if (state.status === "unreachable") set({ nextCheckAt: Date.now() + wait });
  // Not in a hidden tab: `onVisible` checks when it is shown again.
  timer = setTimeout(() => (document.hidden ? undefined : void checkConnection()), wait);
}

/// Ask the control plane for a sign of life now.
export async function checkConnection(): Promise<void> {
  if (!running || checking) return;
  checking = true;
  clearTimeout(timer);
  if (state.nextCheckAt !== null) set({ nextCheckAt: null });
  const answer = await probe();
  checking = false;
  if (!running) return;
  if (answer === "unreachable") {
    set({ status: "unreachable", lastSuccess });
  } else if (answer !== null) {
    if (answer.version !== state.apiVersion) set({ apiVersion: answer.version });
    noteSuccess();
  }
  schedule();
}

function onVisible(): void {
  if (!document.hidden) void checkConnection();
}

/// Watch the connection until the returned function is called.
export function watchConnection(): () => void {
  running = true;
  document.addEventListener("visibilitychange", onVisible);
  void checkConnection();
  return () => {
    running = false;
    clearTimeout(timer);
    document.removeEventListener("visibilitychange", onVisible);
    set({ status: "ok", nextCheckAt: null });
  };
}

export function useConnection(): Connection {
  return useSyncExternalStore(
    (notify) => {
      subscribers.add(notify);
      return () => void subscribers.delete(notify);
    },
    () => state,
  );
}
