// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// Thin client for the control-plane API. Same-origin (the control plane serves this SPA and the
// API), so no CORS. Two auth modes (detected via GET /api/auth/config):
//  - token mode  (governance off): a bearer token in sessionStorage → Authorization header.
//  - session mode (governance on): an HttpOnly session cookie (set on login) → sent automatically
//    with `credentials: "include"`; no token is held by JS (closes the sessionStorage XSS trade-off).

import { isGatewayError, noteSuccess, noteUnreachable } from "./connection";

const TOKEN_KEY = "waf_cp_token";

/// How long a page waits for its data. The answer to a hung request would come too late to be trusted.
const READ_TIMEOUT_MS = 30_000;

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string): void {
  sessionStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  sessionStorage.removeItem(TOKEN_KEY);
}

/// Thrown on a 401 so the app can drop back to the token prompt.
export class UnauthorizedError extends Error {
  constructor() {
    super("unauthorized");
    this.name = "UnauthorizedError";
  }
}

/// Thrown when no answer came from the control plane: connection refused or lost, no answer in time, or a
/// gateway in front of it that says so.
export class UnreachableError extends Error {
  constructor() {
    super("The control plane did not answer.");
  }
}

/// Thrown for an answer that is an error.
export class ApiError extends Error {
  readonly status: number;
  readonly body: string;
  constructor(res: Response, body: string) {
    super(`${res.status} ${res.statusText}: ${body}`);
    this.status = res.status;
    this.body = body;
  }
}

/// Why a load failed, in words for the reader.
export interface Failure {
  text: string;
  /** What the server said, for whoever has to fix it. */
  detail: string | null;
  status: number | null;
}

export function describeError(e: unknown): Failure {
  if (e instanceof UnauthorizedError) return { text: "You are signed out.", detail: null, status: 401 };
  if (e instanceof ApiError) {
    const { status } = e;
    const detail = e.body || null;
    if (status === 403) return { text: "Your role does not allow this (HTTP 403).", detail: null, status };
    if (status === 404) return { text: "Not found (HTTP 404).", detail, status };
    if (status >= 500) return { text: `The control plane answered with an error (HTTP ${status}).`, detail, status };
    return { text: `The control plane refused the request (HTTP ${status}).`, detail, status };
  }
  return { text: e instanceof Error ? e.message : String(e), detail: null, status: null };
}

export function authHeaders(): Record<string, string> {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

/// `cancel` is the caller's: a request it gave up says nothing about the control plane.
async function request<T>(path: string, init: RequestInit, cancel?: AbortSignal): Promise<T> {
  let res: Response;
  let text: string;
  try {
    res = await fetch(path, { ...init, credentials: "include" });
    if (isGatewayError(res.status)) throw new Error(`gateway: ${res.status}`);
    text = await res.text();
  } catch (e) {
    if (cancel?.aborted) throw e;
    noteUnreachable();
    throw new UnreachableError();
  }
  if (res.status === 401) {
    clearToken();
    throw new UnauthorizedError();
  }
  if (!res.ok) throw new ApiError(res, text);
  noteSuccess();
  // Some endpoints reply with a bare "ok" (not JSON); fall back to text.
  if (!text) return undefined as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    return text as unknown as T;
  }
}

function apiFetch<T>(path: string, cancel?: AbortSignal): Promise<T> {
  const timeout = AbortSignal.timeout(READ_TIMEOUT_MS);
  return request<T>(path, { headers: authHeaders(), signal: cancel ? AbortSignal.any([cancel, timeout]) : timeout }, cancel);
}

/// Like `apiFetch`, for work whose length depends on how much is stored: no time limit.
function apiFetchSlow<T>(path: string, cancel?: AbortSignal): Promise<T> {
  return request<T>(path, { headers: authHeaders(), signal: cancel }, cancel);
}

/// POST/PATCH/DELETE with an optional JSON body.
function apiSend<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { ...authHeaders() };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  return request<T>(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
}

// ── DTOs (mirror the Rust model / server response shapes) ─────────────────────────────────────

export interface NodeStatus {
  node: string;
  last_seen: string;
}

export interface DecisionVolume {
  decision: string;
  total: number;
}

export interface SeriesPoint {
  t: string;
  decision: string;
  count: number;
}

export interface LatencyStats {
  node: string;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  sample_count: number;
}

export interface Contribution {
  module: string;
  rule_id: string;
  severity: string | null;
  points: number;
}

export interface DecisionEvent {
  /** The event's row, and its address. A `request_id` can belong to several events. */
  id: number;
  request_id: string;
  ts: string;
  node: string;
  method: string | null;
  path: string | null;
  client_ip: string | null;
  decision: string;
  rule_id: string | null;
  reason: string | null;
  score: number;
  contributions: Contribution[];
}

/// A captured HTTP request (request-capture feature), shown with its denied event.
/// Headers/cookies/body are the raw denied request, with redaction + truncation already applied
/// node-side. The body arrives base64-encoded (`body_b64`). Viewing it is gated (ViewCaptures) and
/// audited server-side.
export interface CapturedRequest {
  request_id: string;
  method: string;
  path: string;
  query: string | null;
  http_version: string;
  headers: [string, string][];
  cookies: [string, string][];
  /** Base64 of the (redacted, possibly truncated) body bytes. */
  body_b64: string;
  /** Original body size in bytes, before any truncation. */
  body_size: number;
  /** True when the stored body was capped node-side. */
  body_truncated: boolean;
  /** Header/field names redacted node-side (drives the banner); never carries the redacted values. */
  redacted: string[];
}

export interface Alert {
  rule_name: string;
  group_key: string;
  fired_at: string;
  severity: string;
  value: number;
  threshold: number;
  summary: string;
}

/// A stored alert with its id (the `GET /api/alerts` row shape).
export interface FiredAlert extends Alert {
  id: number;
}

export type GroupBy = "none" | "client_ip" | "rule_id";

/// The parameters an alert's events are selected with (the rule as it was when it fired).
export interface AlertMatch {
  decision: string | null;
  rule_id: string | null;
  client_ip: string | null;
  group_by: GroupBy;
  window_seconds: number;
}

/// Where an alert's match comes from: the fire-time snapshot (exact), the currently configured rule
/// of the same name (alert fired before snapshots existed — approximate), or nowhere.
export type MatchSource = "snapshot" | "current_config" | "unavailable";

export interface AlertDetail extends FiredAlert {
  match: AlertMatch | null;
  match_source: MatchSource;
  /** Start of the evaluated window; it ends at `fired_at`. */
  window_start: string | null;
  /** The same selection over the window ending now (is the alert still ongoing?); null if unavailable. */
  current: { since: string; count: number; above_threshold: boolean } | null;
}

export interface AlertEvents {
  match_source: MatchSource;
  /** Events currently selected (can differ from the alert's value: late arrivals, retention). */
  total: number;
  events: DecisionEvent[];
}

export interface AlertRule {
  name: string;
  decision: string | null;
  rule_id: string | null;
  client_ip: string | null;
  group_by: GroupBy;
  window_seconds: number;
  threshold: number;
  severity: string;
  cooldown_seconds: number;
}

// ── Rule management DTOs (§7 write-path) ──────────────────────────────────────────────────────

export interface RuleVersionMeta {
  id: number;
  author: string;
  note: string;
  created_at: string;
  current: boolean;
}

export interface RuleVersion {
  id: number;
  content: string;
  author: string;
  note: string;
  created_at: string;
}

export interface CurrentRule {
  version: number | null;
  content: string | null;
}

export interface NodeRuleStatus {
  node: string;
  applied_version: number | null;
  status: string;
  detail: string;
  reported_at: string;
  /** How often the agent reports; null for an agent that reports only changes. */
  poll_interval_seconds: number | null;
  /** Four reports in a row are missing, so `status` is old news. Null: cannot tell. */
  silent: boolean | null;
}

// ── Compliance report DTOs (§8) ───────────────────────────────────────────────────────────────

export interface DecisionCount {
  decision: string;
  count: number;
}

export interface RuleCount {
  rule_id: string;
  count: number;
}

export interface ComplianceReport {
  report_version: number;
  period: { from: string; to: string };
  generated_at: string;
  generated_by: string;
  sections: {
    access_control: {
      total_users: number;
      admins: number;
      disabled_accounts: number;
      active_sessions: number;
      auth_sources: { local: number; oidc: number; other: number };
      users: GovUser[];
      service_tokens: ServiceTokenInfo[];
      controls: string[];
    };
    audit_integrity: {
      chain_ok: boolean;
      verified_through_seq: number;
      chain_head_hash: string;
      total_records: number;
      break_reason: string | null;
      events_in_period: {
        total_in_period: number;
        logins_success: number;
        logins_failed: number;
        throttled: number;
        admin_actions: number;
        rule_changes: number;
      };
      sample: AuditRecord[];
      controls: string[];
    };
    waf_effectiveness: {
      denied_in_period: DecisionCount[];
      top_rules: RuleCount[];
      nodes_covered: string[];
      cumulative_totals: DecisionCount[];
      caveat: string;
      controls: string[];
    };
    alerts_incidents: {
      total: number;
      fired_alerts: Alert[];
      controls: string[];
    };
  };
  content_hash: string;
  signature: string;
  public_key: string;
}

// ── Governance DTOs (§8) ────────────────────────────────────────────────────────────────────────

export type Role = "viewer" | "operator" | "admin";

export interface AuthConfigInfo {
  governance: boolean;
  oidc: boolean;
}

export interface Me {
  actor: string;
  role: Role;
  via: "session" | "token";
}

export interface GovUser {
  id: number;
  username: string;
  role: Role;
  disabled: boolean;
  auth_source: string;
  created_at: string;
}

export interface ServiceTokenInfo {
  id: number;
  name: string;
  role: Role;
  revoked: boolean;
  created_at: string;
}

export interface CreatedToken {
  id: number;
  name: string;
  role: Role;
  token: string;
}

export interface SessionInfo {
  id: string;
  created_at: string;
  expires_at: string;
  current: boolean;
}

export interface AuditRecord {
  seq: number;
  ts: string;
  actor: string;
  action: string;
  target: string | null;
  details: string;
  prev_hash: string;
  hash: string;
  signature: string;
}

export interface VerifyResult {
  ok: boolean;
  count: number;
  public_key: string;
  broken_seq?: number;
  reason?: string;
}

// ── Endpoints ─────────────────────────────────────────────────────────────────────────────────

/** How an observed endpoint relates to the app's declared OpenAPI contract (§4-B pt3 discovery). */
export type ApiClassification = "documented" | "shadow" | "unclassified";

/** One inventoried endpoint (templated) from the API attack-surface inventory. */
export interface ApiEndpoint {
  method: string;
  path: string;
  classification: ApiClassification;
  hits: number;
  first_seen: string;
  last_seen: string;
}

export const UI_VERSION = __APP_VERSION__;

/// The reads that panels load through `useApi` take its signal, which ends those no longer wanted.
export const api = {
  clusterStatus: (cancel: AbortSignal) => apiFetch<NodeStatus[]>("/api/cluster/status", cancel),
  decisionsVolume: (cancel: AbortSignal) => apiFetch<DecisionVolume[]>("/api/decisions/volume", cancel),
  decisionsSeries: (windowSeconds: number, bucketSeconds: number, cancel: AbortSignal) =>
    apiFetch<SeriesPoint[]>(
      `/api/decisions/series?window_seconds=${windowSeconds}&bucket_seconds=${bucketSeconds}`,
      cancel,
    ),
  latency: (cancel: AbortSignal) => apiFetch<LatencyStats[]>("/api/latency", cancel),
  events: (params: {
    rule_id?: string;
    decision?: string;
    client_ip?: string;
    request_id?: string;
    /** RFC3339 inclusive bounds on the event time. */
    since?: string;
    until?: string;
    limit?: number;
  }, cancel: AbortSignal) => {
    const q = new URLSearchParams();
    if (params.rule_id) q.set("rule_id", params.rule_id);
    if (params.decision) q.set("decision", params.decision);
    if (params.client_ip) q.set("client_ip", params.client_ip);
    if (params.request_id) q.set("request_id", params.request_id);
    if (params.since) q.set("since", params.since);
    if (params.until) q.set("until", params.until);
    if (params.limit) q.set("limit", String(params.limit));
    const qs = q.toString();
    return apiFetch<DecisionEvent[]>(`/api/events${qs ? `?${qs}` : ""}`, cancel);
  },
  event: (id: number, cancel: AbortSignal) => apiFetch<DecisionEvent>(`/api/events/rows/${id}`, cancel),
  /** The full captured request for a denied event. Gated by ViewCaptures; the view is audited. */
  eventCapture: (id: number) => apiFetch<CapturedRequest>(`/api/events/rows/${id}/capture`),
  alerts: (limit: number, cancel: AbortSignal) => apiFetch<FiredAlert[]>(`/api/alerts?limit=${limit}`, cancel),
  alert: (id: number, cancel: AbortSignal) => apiFetch<AlertDetail>(`/api/alerts/${id}`, cancel),
  /** The denied events behind an alert (its window, rule filters and fired group), newest first. */
  alertEvents: (id: number, limit: number, offset: number, cancel: AbortSignal) =>
    apiFetch<AlertEvents>(`/api/alerts/${id}/events?limit=${limit}&offset=${offset}`, cancel),
  alertRules: (cancel: AbortSignal) => apiFetch<AlertRule[]>("/api/alerts/rules", cancel),

  // ── API attack-surface inventory (§4-B pt3 discovery) ──
  // Slow: it reads every stored event.
  inventory: (cancel: AbortSignal) => apiFetchSlow<ApiEndpoint[]>("/api/inventory", cancel),
  inventoryDrift: () => apiFetchSlow<ApiEndpoint[]>("/api/inventory/drift"),

  // ── Rule management (§7 write-path) ──
  ruleVersions: (cancel: AbortSignal) => apiFetch<RuleVersionMeta[]>("/api/rules/versions", cancel),
  ruleVersion: (id: number) => apiFetch<RuleVersion>(`/api/rules/versions/${id}`),
  ruleCurrent: () => apiFetch<CurrentRule>("/api/rules/current"),
  publishRule: (content: string, note: string) =>
    apiSend<{ id: number }>("POST", "/api/rules/versions", { content, note }),
  rollbackRule: (version: number) => apiSend<string>("POST", "/api/rules/rollback", { version }),
  ruleNodes: (cancel: AbortSignal) => apiFetch<NodeRuleStatus[]>("/api/rules/nodes", cancel),

  // ── Governance (§8) ──
  /** Public — tells the UI which login flow to use. */
  authConfig: () => apiFetch<AuthConfigInfo>("/api/auth/config"),
  login: (username: string, password: string) => apiSend<Me>("POST", "/api/login", { username, password }),
  logout: () =>
    request<string>("/api/logout", {
      method: "POST",
      headers: authHeaders(),
      signal: AbortSignal.timeout(READ_TIMEOUT_MS),
    }),
  me: () => apiFetch<Me>("/api/me"),
  oidcLoginUrl: () => "/api/auth/oidc/login",

  users: (cancel: AbortSignal) => apiFetch<GovUser[]>("/api/users", cancel),
  createUser: (username: string, password: string, role: Role) =>
    apiSend<{ id: number }>("POST", "/api/users", { username, password, role }),
  updateUser: (id: number, patch: { role?: Role; disabled?: boolean }) =>
    apiSend<string>("PATCH", `/api/users/${id}`, patch),
  deleteUser: (id: number) => apiSend<string>("DELETE", `/api/users/${id}`),
  resetPassword: (id: number, new_password: string) =>
    apiSend<string>("POST", `/api/users/${id}/password`, { new_password }),

  tokens: (cancel: AbortSignal) => apiFetch<ServiceTokenInfo[]>("/api/tokens", cancel),
  createToken: (name: string, role: Role) => apiSend<CreatedToken>("POST", "/api/tokens", { name, role }),
  revokeToken: (id: number) => apiSend<string>("DELETE", `/api/tokens/${id}`),

  audit: (limit: number, cancel: AbortSignal) => apiFetch<AuditRecord[]>(`/api/audit?limit=${limit}`, cancel),
  verifyAudit: () => apiFetchSlow<VerifyResult>("/api/audit/verify"),

  complianceReport: (from: string, to: string) =>
    apiFetchSlow<ComplianceReport>(
      `/api/compliance/report?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
    ),
  verifyCompliance: (bundle: ComplianceReport) =>
    apiSend<{ ok: boolean }>("POST", "/api/compliance/verify", bundle),

  sessions: (cancel: AbortSignal) => apiFetch<SessionInfo[]>("/api/sessions", cancel),
  revokeSession: (id: string) => apiSend<string>("DELETE", `/api/sessions/${encodeURIComponent(id)}`),
  changePassword: (old_password: string, new_password: string) =>
    apiSend<string>("POST", "/api/me/password", { old_password, new_password }),
};

/// Verify a token by hitting a protected endpoint; returns true if accepted.
export async function verifyToken(): Promise<boolean> {
  try {
    await apiFetch("/api/cluster/status");
    return true;
  } catch (e) {
    if (e instanceof UnauthorizedError) return false;
    // A non-auth error (e.g. 500) means the token was accepted but the call failed — treat as
    // authenticated so the app can surface the real error rather than looping on the login screen.
    return true;
  }
}
