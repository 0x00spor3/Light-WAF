# waf-controlplane (enterprise, Apache-2.0)

Control plane for Light WAF (`ARCHITECTURE_ENTERPRISE.md` §7). A **separate service** — never on
the WAF data port — that consumes the **OPEN telemetry** and persists it for long-term retention,
dashboards and **blocked-request drill-down**.

- **Zero-core datapath.** It consumes the telemetry *contract* (the structured JSON decision-log +
  the Prometheus `/metrics` ABI), not the datapath crate — it deliberately does **not** depend on
  `waf-core`. Its DTOs mirror the frozen decision-log schema (see the core's `score_contributions`
  shape test), so it can ingest logs from a core it does not share a build with.
- **v1 = read-only observability**, plus the **§7 write path (rule management, v3)**: the control
  plane versions one managed SecRule `.conf` and a per-node agent (`waf-node-agent`) pushes it to the
  WAF, which hot-reloads on SIGHUP. Still zero-core — the agent only writes a file
  the core already loads (`[modules.crs].files`). Gated by §8 governance (RBAC `ManageRules` + audit).

## Status: v1 read API + v2 alerting + web dashboard + §7 rule-management write path complete

Implemented: config, data model + Postgres store (Phase 1); ingestion — a `/metrics` scraper and a
decision-log ingest endpoint with request/decision correlation (Phase 2); the read API (Phase 3);
end-to-end bite-test against a real WAF node (Phase 4); alerting — config rules → background evaluator
→ fired-record + cooldown → webhook, generic or Slack-compatible (v2); and the **web dashboard** (§7) — a React + Vite +
Recharts SPA under `ui/`, with an `GET /api/decisions/series` time-series endpoint and a `GET
/api/version` drift check.

### HTTP routes

`/healthz`, `/api/version` and the static UI (when `ui_dir` is set) are **public**; every other route
requires `Authorization: Bearer <api_token>` when a token is configured. (A formal OpenAPI spec is a
follow-on.) Every answer carries the security headers (`security_headers` in `server.rs`), and those of
`/api/` are `no-store`.

| Method + path | Purpose |
|---|---|
| `GET /healthz` | Liveness (public). |
| `GET /api/version` | Backend version (public), so the UI can warn on a UI↔API version drift. |
| `POST /ingest/events?node=<name>` | Ingest a NDJSON batch of decision-log lines from `<name>`. |
| `GET /api/cluster/status` | Scraped nodes + last-seen timestamp. |
| `GET /api/decisions/volume` | Current per-decision totals (latest counter snapshot). |
| `GET /api/decisions/series?window_seconds=&bucket_seconds=` | Denied-event counts over time. `bucket_seconds` ∈ {60, 300, 3600}; the window is capped at 7 days server-side. |
| `GET /api/latency` | Per-node p50/p95/p99 (ms) from the latest histogram snapshot. |
| `POST /ingest/captures` | Ingest one captured request (sent by `waf-capture`; a retry is absorbed). |
| `GET /api/events?rule_id=&decision=&client_ip=&request_id=&since=&until=&limit=` | Search denied-request events (newest first), each with its row `id`. `since`/`until` are inclusive RFC3339 bounds. |
| `GET /api/events/rows/{id}` | Full drill-down of one event: the reconstructed verdict + per-rule breakdown. |
| `GET /api/events/rows/{id}/capture` | Its captured request. Needs `ViewCaptures`; every view is audited. 404 when there is none, or when it also fits another stored event. |
| `GET /api/events/{request_id}`, `…/capture` | The same for the newest event with that request id. Nodes older than 1.0.12 repeat their ids: prefer the row. |
| `GET /api/alerts?limit=` | Recent fired alerts (v2), newest first, each with its `id`. |
| `GET /api/alerts/rules` | The configured alert rules (v2). |
| `GET /api/alerts/{id}` | One fired alert, the `match` (filters, grouping, window) its events are selected with, its `match_source` (`snapshot` \| `current_config` \| `unavailable`), the window start, and `current`: the same selection over the window ending now (`count`, `above_threshold`). |
| `GET /api/alerts/{id}/events?limit=&offset=` | The denied events behind the alert: in its window, matching its rule, in the fired group, newest first, plus the `total`. 404 when `match_source` is `unavailable`. |
| `GET /api/siem/status` | SIEM export status (§9): per (destination, stream) cursor / head / **lag** / last delivery. |
| `GET /api/stream` | Live change stream (SSE): emits `event: events` / `event: alerts` notices so the dashboard refreshes the moment data changes (notify-then-pull; no payload). A comment is sent as soon as the subscription is in place. |

Rule management (§7 write path) — publish/rollback require `ManageRules` (operator+, audited); the
agent-facing routes require only `ReadObservability`. Available in both governance-on and -off mode:

| Method + path | Purpose |
|---|---|
| `GET/POST /api/rules/versions` | List versions / publish a new one (becomes current). |
| `GET /api/rules/versions/{id}` | One version (full managed `.conf` content). |
| `POST /api/rules/rollback` | Re-point the live pointer to an existing version. |
| `GET /api/rules/current` | The current version `{version, content}` (agent poll). |
| `POST /api/rules/status` | An agent reports its applied version + outcome, on every poll, with its `poll_interval_seconds`. |
| `GET /api/rules/nodes` | Per-node convergence: applied version, last outcome, and `silent` (four reports in a row are missing; `null` if the agent sends no interval). |

When **governance** (§8) is enabled, `/api/*` is gated by a session cookie (a human, RBAC per role) or
the bearer (a machine/admin principal), and these endpoints are added:

| Method + path | Purpose |
|---|---|
| `POST /api/login` | Log in (username/password) → HttpOnly session cookie (public). |
| `POST /api/logout` | Invalidate the current session. |
| `GET /api/me` | The current principal (actor, role, session vs token). |
| `GET/POST /api/users`, `PATCH/DELETE /api/users/{id}` | User management (admin). |
| `GET /api/audit?limit=` | The signed audit log, newest first (admin). |
| `GET /api/audit/verify` | Verify the audit hash chain + signatures (admin). |
| `GET /api/compliance/report?from=&to=` | A signed SOC2/PCI evidence bundle for the period (admin). |
| `POST /api/compliance/verify` | Re-verify a posted compliance bundle's signature (admin). |

Governance **v2** adds SSO + hardening:

| Method + path | Purpose |
|---|---|
| `GET /api/auth/oidc/login` → `…/callback` | OIDC SSO (Authorization Code + PKCE) → session cookie. |
| `GET/POST /api/tokens`, `DELETE /api/tokens/{id}` | Named, revocable, role-bound service tokens (admin). |
| `GET /api/sessions`, `DELETE /api/sessions/{id}` | List / revoke your own sessions. |
| `DELETE /api/users/{id}/sessions` | Revoke all of a user's sessions (admin). |
| `POST /api/me/password` | Change your password (revokes your other sessions). |
| `POST /api/users/{id}/password` | Reset a user's password (admin). |

### Web UI

A React + Vite + TypeScript SPA (`ui/`, charts via Recharts) consuming the read API (same-origin, no
CORS). Build it with Node 22 / npm 10:

```sh
cd ui && npm ci && npm run build      # → ui/dist  (npm audit should report 0 vulnerabilities)
```

Two serving modes:

- **Dev override** — set `[controlplane].ui_dir = "…/ui/dist"`; the backend serves it via `ServeDir`
  (decoupled from `cargo build`). Or run `npm run dev` in `ui/` for a hot-reload dev server that
  proxies `/api` to a control plane on `:9600`.
- **Single-binary (production)** — embed `ui/dist` into the binary with the **`embed-ui`** cargo
  feature and leave `ui_dir` unset:

  ```sh
  cd ui && npm run build && cd ..
  cargo build --release --features embed-ui
  ```

Static assets are public; only `/api/*` (+ `/ingest`) sit behind the auth layer. A plain `cargo build`
(feature off) needs no frontend and simply serves no UI. See `scripts/controlplane/RUNBOOK.md` §E.

**Auth in the UI (§8):** the SPA auto-detects the mode via `GET /api/auth/config`. With governance ON it
logs in with username/password (+ a "Sign in with SSO" button when OIDC is configured) backed by an
**HttpOnly session cookie** — no token in `sessionStorage` — and exposes the role-gated governance views
(Users / Tokens / Audit / **Compliance** / Account). With governance OFF it falls back to the bearer-token
prompt (backward-compat). See RUNBOOK §H. The **Rules** view (§7 write path — publish / rollback / per-node
convergence, shown to operator+/admin) is documented in RUNBOOK §I; the per-node agent is the
`waf-node-agent` crate. The **Compliance** view (admin — a signed SOC2/PCI evidence bundle with
print-to-PDF) is documented in RUNBOOK §K.

**E2E tests:** a committed Playwright suite (`ui/tests/e2e/`) drives the SPA in a real browser against
the real backend — two binaries (token mode + session mode) on a Postgres — covering auth (both modes),
RBAC, every view, and the key write flows (publish rule, compliance generate/verify, audit verify).
Run with `npm run e2e` (needs `WAF_CP_DATABASE_URL` + a fresh Postgres). See RUNBOOK §M.

### Demo environment

```sh
cd ui && npm ci && npm run demo      # needs Docker; WAF_CP_DATABASE_URL is ignored
```

Builds the UI, the control plane and the node agent and starts them on <http://127.0.0.1:9600> with
governance on, two fake nodes that serve `/metrics`, each with a real node agent, about 430 denied requests over the last
24 hours, three alerts, two rule versions and one captured request (the newest event). Sign in as one of
the demo users (fixed passwords: the demo listens on loopback only and its data is thrown away):

| User | Password | Role |
|---|---|---|
| `admin` | `demo-admin` | admin |
| `omar` | `demo-omar` | operator |
| `vera` | `demo-vera` | viewer |

Type a command to break something while you watch:

| Command | Simulates |
|---|---|
| `node down [name]` / `node up [name]` | a node that stops answering, with its agent (default `edge-2`) |
| `cp down` / `cp up` | the control plane killed; pages already open stay open |
| `empty` / `seed` | an empty database, as on a fresh install / the demo data again |

`npm run demo -- --empty` or `-- --node-down` starts in that state, `-- --port N` moves it. The
database is a throwaway container, removed on exit. `npm run dev` next to it adds hot reload.

### Screenshots

```sh
npx playwright install chromium      # once
npm run screenshots -- --label before
# …change the UI…
npm run screenshots -- --label after
git diff --no-index --stat screenshots/before screenshots/after
```

Saves every page at 1440 and 390 px to `ui/screenshots/<label>/<state>/` (git-ignored), on a demo of its
own, in four states: `data`, `node-down` (the two pages that show nodes), `api-down` and `empty`;
`--state data` takes only one. Times and random values are pinned, so an unchanged UI gives identical
files.

## SIEM export (§9)

A background forwarder PUSHes the stored events (denied verdicts + the signed audit log + alerts) to
configured SIEM sinks, normalized into a versioned, ECS-like event and sent as NDJSON or CEF. Delivery is **at-least-once**
(a `(destination, stream)` cursor advances only on a whole-batch 2xx ack; the SIEM dedups on the stable
`event.id`); backpressure is bounded by Postgres retention, and the lag is exposed by `GET /api/siem/status`.
Configure under `[controlplane.siem]` (default off), secrets via `WAF_CP_SIEM_AUTH_<NAME>`. See RUNBOOK §L.

## Storage

Postgres (`sqlx`, pure-Rust driver, runtime queries → `cargo build` needs no database). The store
tests are **env-gated** on `WAF_CP_DATABASE_URL` (skipped when unset):

```sh
docker run -d --name waf-cp-pg -p 5432:5432 -e POSTGRES_PASSWORD=pw postgres:16
WAF_CP_DATABASE_URL=postgres://postgres:pw@localhost:5432/postgres \
  cargo test -p waf-controlplane
```
