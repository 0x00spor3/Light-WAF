// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// The demo data set: ~430 denied requests over the last 24 hours, as the decision-log lines a real WAF
// node ships. Deterministic: same anchor → same bytes, so two screenshot runs can be compared.
//
// Rule ids, severities, points (critical 6, warning 3, notice 2), the default threshold (5) and the
// `reason` strings are the core's own (waf-detection rule tables, waf-pipeline `threshold_check`,
// waf-detection `rate_limit.rs` / `request_smuggling.rs` / `graphql.rs`).

const THRESHOLD = 5;
const POINTS = { critical: 6, warning: 3, notice: 2 };

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;

export const NODES = ["edge-1", "edge-2"];

/** The event whose full request is captured: the newest one, so it is the first row in Events. */
export const CAPTURED_REQUEST_ID = "req-c1f0a6e2943b7d58-51c9e";

/** How long before the end of the data it happened. */
const CAPTURED_AGO = 4 * MINUTE;

/** The random part of each node's request ids: one per process, so a node that restarts gets another. */
const PROCESS_IDS = { "edge-1": "c1f0a6e2943b7d58", "edge-2": "5e08b9d47a21f36c" };

// Blocked requests: [weight, method, path, [module, rule, severity][]]. The event's `rule_id` is the
// last contribution's, as in the pipeline.
const BLOCKED = [
  [16, "GET", "/search?q=1%27%20OR%201%3D1", [["sqli", "sqli-tautology-or", "critical"]]],
  [14, "GET", "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users", [["sqli", "sqli-union-select", "critical"]]],
  [
    7,
    "GET",
    "/products?id=-1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables",
    [
      ["sqli", "sqli-union-select", "critical"],
      ["sqli", "sqli-information-schema", "critical"],
    ],
  ],
  [
    5,
    "GET",
    "/products?id=1%27%20AND%201%3D1%20%27--",
    [
      ["sqli", "sqli-tautology-and", "warning"],
      ["sqli", "sqli-quote-comment", "warning"],
    ],
  ],
  [13, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", [["xss", "xss-script-tag", "critical"]]],
  [8, "POST", "/api/v1/comments", [["xss", "xss-event-handler", "critical"]]],
  [
    9,
    "GET",
    "/static/..%2f..%2f..%2fetc/passwd",
    [
      ["path_traversal", "pt-dotdot-traversal", "critical"],
      ["path_traversal", "pt-sensitive-unix", "critical"],
    ],
  ],
  [6, "POST", "/api/v1/diagnostics/ping", [["rce", "rce-chained-command", "critical"]]],
  [5, "POST", "/api/v1/webhooks", [["ssrf", "ssrf-cloud-metadata", "critical"]]],
  [
    4,
    "POST",
    "/api/v1/users/search",
    [
      ["nosql", "nosql-where-js", "critical"],
      ["nosql", "nosql-operator", "warning"],
    ],
  ],
  [3, "POST", "/api/v1/profile", [["ssti", "ssti-template-arithmetic", "critical"]]],
  [6, "GET", "/.env", [["scanner", "scanner-tool-ua", "critical"]]],
  [4, "GET", "/wp-login.php", [["scanner", "scanner-tool-ua", "critical"]]],
];

// Rejected requests: [weight, rule, reason, status, request]. The rate limiter and the smuggling check
// deny in the connection phase, before the node logs the `→ request` line, so those events really do
// reach the control plane without a method, a path or a client IP (`request` is null).
const REJECTED = [
  [8, "rate-limit", "rate limit exceeded", 429, null],
  [2, "request-smuggling", "content-length and transfer-encoding both present", 400, null],
  [1, "request-smuggling", "obfuscated or non-chunked transfer-encoding", 400, null],
  [2, "graphql", "graphql query nesting depth exceeds limit", 400, { method: "POST", path: "/graphql", client_ip: "192.0.2.61" }],
];

const CLIENTS = [
  [9, "203.0.113.42"],
  [6, "198.51.100.17"],
  [5, "203.0.113.118"],
  [4, "192.0.2.61"],
  [3, "198.51.100.204"],
  [2, "192.0.2.150"],
  [2, "203.0.113.9"],
  [1, "2001:db8:4f::1c"],
];

/** The bursts behind the seeded alerts. `endedAgo` is when the alert fired. */
const BURSTS = [
  { client: "198.51.100.23", node: "edge-1", endedAgo: 9 * HOUR + 12 * MINUTE, seconds: 50, count: 48, kinds: [0, 1, 2] },
  { client: null, node: "edge-2", endedAgo: 3 * HOUR + 7 * MINUTE, seconds: 240, count: 31, kinds: null },
  { client: "203.0.113.77", node: "edge-1", endedAgo: 41 * MINUTE, seconds: 55, count: 34, kinds: [6, 11, 12] },
];
const BACKGROUND_EVENTS = 320;

/** Small seeded PRNG (mulberry32): `Math.random` would make two runs differ. */
function prng(seed) {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(rand, weighted) {
  let r = rand() * weighted.reduce((sum, w) => sum + w[0], 0);
  return weighted.find((w) => (r -= w[0]) < 0) ?? weighted[weighted.length - 1];
}

function blocked([, method, path, rules], client) {
  const contributions = rules.map(([module, rule_id, severity]) => ({ module, rule_id, severity, points: POINTS[severity] }));
  const score = contributions.reduce((sum, c) => sum + c.points, 0);
  return {
    request: { method, path, client_ip: client },
    decision: {
      message: "request blocked",
      rule_id: contributions[contributions.length - 1].rule_id,
      reason: `anomaly score ${score} >= threshold ${THRESHOLD}`,
      score,
      score_contributions: JSON.stringify(contributions),
    },
  };
}

function rejected([, rule_id, reason, status, request]) {
  return { request, decision: { message: "request rejected", rule_id, reason, status, score_contributions: "[]" } };
}

/** Every demo event, oldest first: `{ ts, node, requestId, request, decision }`. */
export function buildEvents(anchor) {
  const rand = prng(20260101);
  const events = [];

  for (let i = 0; i < BACKGROUND_EVENTS; i++) {
    // Skip the edge of the Overview's default 6 h window, which moves while the demo starts: an event
    // there would be in the chart or out of it depending on how long the start took.
    let ago;
    do {
      ago = 6 * MINUTE + rand() * (24 * HOUR - 20 * MINUTE);
    } while (ago > 5 * HOUR + 40 * MINUTE && ago < 6 * HOUR + 10 * MINUTE);
    const node = rand() < 0.6 ? "edge-1" : "edge-2";
    const denied = rand() < 0.88 ? blocked(pick(rand, BLOCKED), pick(rand, CLIENTS)[1]) : rejected(pick(rand, REJECTED));
    events.push({ ts: anchor - ago, node, ...denied });
  }

  for (const b of BURSTS) {
    for (let i = 0; i < b.count; i++) {
      const ts = anchor - b.endedAgo - ((b.count - 1 - i) * b.seconds * SECOND) / b.count;
      const denied = b.kinds ? blocked(BLOCKED[b.kinds[i % b.kinds.length]], b.client) : rejected(REJECTED[0]);
      events.push({ ts, node: b.node, ...denied });
    }
  }

  events.sort((x, y) => x.ts - y.ts);
  // The core numbers requests per process; the gaps are the allowed requests in between.
  const counters = { "edge-1": 0x2f0a1, "edge-2": 0x2f0a1 };
  for (const e of events) {
    counters[e.node] += 1 + Math.floor(rand() * 300);
    e.requestId = `req-${PROCESS_IDS[e.node]}-${counters[e.node].toString(16)}`;
  }

  events.push({
    ts: anchor - CAPTURED_AGO,
    node: "edge-1",
    requestId: CAPTURED_REQUEST_ID,
    ...blocked([0, "POST", "/api/v1/login", [["sqli", "sqli-tautology-or", "critical"]]], "203.0.113.42"),
  });
  return events;
}

/** One event as the NDJSON a log shipper sends: the `→ request` line, when there is one, then the verdict. */
export function toLogLines(e) {
  const timestamp = new Date(e.ts).toISOString();
  const line = (level, fields) => JSON.stringify({ timestamp, level, fields: { ...fields, request_id: e.requestId }, target: "waf_proxy" });
  const lines = [line("WARN", e.decision)];
  if (e.request) lines.unshift(line("INFO", { message: "→ request", ...e.request }));
  return lines;
}

/** The captured request, as the node ships it: the password never left the node. */
export function buildCapture(anchor) {
  const body = "username=admin%27%20OR%201%3D1--&password=***REDACTED***&remember=1";
  return {
    request_id: CAPTURED_REQUEST_ID,
    requested_at_unix_ms: anchor - CAPTURED_AGO,
    method: "POST",
    path: "/api/v1/login",
    query: null,
    http_version: "HTTP/1.1",
    headers: [
      ["host", "shop.example.com"],
      ["user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"],
      ["content-type", "application/x-www-form-urlencoded"],
      ["content-length", String(Buffer.byteLength(body))],
      ["authorization", "***REDACTED***"],
    ],
    cookies: [
      ["session", "***REDACTED***"],
      ["locale", "en"],
    ],
    body_b64: Buffer.from(body).toString("base64"),
    body_size: Buffer.byteLength(body),
    body_truncated: false,
    redacted: ["authorization", "session", "password"],
  };
}

/**
 * The alerts the evaluator would have fired at the end of each burst. It only evaluates windows ending
 * now, so past alerts have to be written directly; the counts come from the stored events.
 */
export function alertsSql(anchor) {
  return BURSTS.map((b) => {
    const firedAt = `'${new Date(anchor - b.endedAgo).toISOString()}'::timestamptz`;
    const rule = b.client
      ? { name: "block-burst-per-ip", decision: "blocked", group: "client_ip", key: b.client, window: 60, threshold: 20, severity: "critical" }
      : { name: "rejected-spike", decision: "rejected", group: "none", key: "", window: 300, threshold: 25, severity: "warning" };
    const suffix = b.client ? ` for client_ip=${b.client}` : "";
    return `INSERT INTO alerts (rule_name, group_key, fired_at, severity, value, threshold, summary,
        match_window_seconds, match_group_by, match_decision)
      SELECT '${rule.name}', '${rule.key}', ${firedAt}, '${rule.severity}', count(*), ${rule.threshold},
        '${rule.name}: ' || count(*) || ' events ≥ ${rule.threshold}${suffix}',
        ${rule.window}, '${rule.group}', '${rule.decision}'
      FROM decision_events
      WHERE decision = '${rule.decision}' AND ts <= ${firedAt} AND ts >= ${firedAt} - interval '${rule.window} seconds'
        ${b.client ? `AND client_ip = '${b.client}'` : ""};`;
  }).join("\n");
}

/** Two versions of the managed rules, with the age each one gets. */
export const RULE_VERSIONS = [
  {
    author: "admin",
    note: "Baseline: block the legacy admin path",
    age: 6 * 24 * HOUR,
    content: `# Managed by the control plane.
SecRule REQUEST_URI "@rx (?i)^/legacy-admin" "id:9001,phase:1,severity:CRITICAL,block,msg:'Legacy admin path'"
SecRule ARGS "@rx (?i)\\bxp_cmdshell\\b" "id:9002,phase:2,severity:CRITICAL,block,msg:'MSSQL command execution'"
`,
  },
  {
    author: "omar",
    note: "Add export endpoint guard",
    age: 20 * HOUR,
    content: `# Managed by the control plane.
SecRule REQUEST_URI "@rx (?i)^/legacy-admin" "id:9001,phase:1,severity:CRITICAL,block,msg:'Legacy admin path'"
SecRule ARGS "@rx (?i)\\bxp_cmdshell\\b" "id:9002,phase:2,severity:CRITICAL,block,msg:'MSSQL command execution'"
SecRule REQUEST_URI "@rx (?i)/export/all" "id:9003,phase:1,severity:WARNING,block,msg:'Bulk export'"
`,
  },
];
