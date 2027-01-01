<!-- SPDX-FileCopyrightText: 2026 0x00spor3
     SPDX-License-Identifier: Apache-2.0 -->

# 4. Control plane & dashboard

The control plane is a separate service that consumes the WAF's telemetry, stores it in Postgres, and
serves the dashboard and API. It is **read-only over the data path** — it never sits between clients and
your backend, and it does not depend on the WAF's code, only on its telemetry contract.

## Configuration

The control plane reads one TOML file ([`controlplane.toml`](../crates/waf-controlplane/controlplane.toml)).
Secrets are best supplied via environment variables that override the file.

```toml
[controlplane]
listen                  = "127.0.0.1:9600"   # the read/ingest API + dashboard
retention_days          = 30                 # delete telemetry older than this (0 = keep forever)
scrape_interval_seconds = 15                 # how often to scrape node /metrics
# database_url = "postgres://…"              # prefer WAF_CP_DATABASE_URL
# api_token    = "change-me"                 # prefer WAF_CP_API_TOKEN (governance-off bearer)
# ui_dir       = "…/ui/dist"                 # DEV override; production embeds the UI (leave unset)

# Request-capture retention (hard-delete). Independent of — and deliberately SHORTER than —
# retention_days: captured requests may hold raw secrets, so the reaper prunes them aggressively.
[controlplane.captures]
retention_hours = 168                        # 7 days (0 = keep forever, not recommended)

# WAF nodes whose /metrics to scrape (pull side). Node identity is set here, never by the core.
[[controlplane.nodes]]
name        = "edge-1"
metrics_url = "http://10.0.0.1:9090/metrics"
```

| Env var | Overrides |
|---|---|
| `WAF_CP_DATABASE_URL` | `database_url` |
| `WAF_CP_API_TOKEN` | `api_token` (the static bearer used when governance is off) |

The control plane applies its schema migrations at boot; point it at an empty database and it sets
itself up.

## Feeding it telemetry

Two independent paths, use either or both:

- **Push — the decision log.** Ship the WAF's structured JSON decision-log lines to
  `POST /ingest/events?node=<name>` as an NDJSON batch (bearer-authenticated). This carries the full
  per-request verdict and score breakdown that powers Events and the drill-down.
- **Pull — metrics.** List nodes under `[[controlplane.nodes]]`; the scraper polls their Prometheus
  `/metrics` on `scrape_interval_seconds` for volumes and latency.
- **Push — request captures (optional).** When a node has [request capture](03-waf-configuration.md#request-capture)
  enabled, its shipper posts each full denied request to `POST /ingest/captures` (bearer-authenticated,
  idempotent) on a side-channel. These are stored separately, pruned by `[controlplane.captures]`, and
  surfaced in the drill-down — see below.

## The dashboard

Open the `listen` address in a browser. The dashboard is a single-page app with a left rail grouped by
what you're doing — **Monitor**, **Manage**, **Govern** — plus your account. Which groups appear
depends on your role (see [Governance](06-governance.md)); with governance off you get the Monitor and
Manage views behind the bearer token.

### How fresh is what you see

Panels that refresh by themselves show when they were last updated. **Live** means that the page changes the
moment something happens (Events, Alerts, API Inventory), and appears only while that connection is up.

| You see | It means |
|---|---|
| `Not updated since …` in a panel | Its last refresh failed or is late. The data stays, statuses lose their colour. It tries again by itself; **Retry now** does not wait. |
| `Control plane unreachable since …` on top | Nothing answers: the control plane is down, or your network or proxy is. The WAF nodes keep working without it. Pages catch up by themselves when it is back. |
| `You are signed out` on top | Your session ended or was revoked, or the token is no longer valid. **Sign in again** brings you back to the same page; copy any text you have not saved first. If you signed in again in another tab, it just goes on. |
| `Sign-out failed` on top | The control plane could not end your session, so the next person at this computer could still use it. **Try again**, or have an admin revoke your sessions. |
| An error instead of the data | It could not be loaded at all. The text says why. |

A database outage is not a sign-out: the panels fail or go stale, and your session is still there afterwards.
The control plane gives up on the database after 5 s and answers with an error; its log has the details.

If "live" never appears, a proxy is probably holding back `GET /api/stream` (turn off response buffering for
it). The pages still refresh every 20 to 30 seconds.

### Behind a proxy

The control plane sends a strict `Content-Security-Policy`: the dashboard runs only its own files and cannot be
shown inside another page. A proxy that adds scripts to pages must not do so here. The control plane speaks
plain HTTP, so `Strict-Transport-Security` belongs on the proxy that terminates TLS.

### Monitor

- **Overview** — the operational snapshot. Instrument readouts (total requests, allowed, blocked,
  rejected, and a **block rate**), a **Traffic disposition** bar showing how all traffic was disposed,
  a **Denied mix** bar breaking blocked vs rejected, denied events over time, per-node latency
  (p50/p95/p99), and cluster status (which nodes are reporting and when they were last seen).
- **Events** — search denied requests (filter by `rule_id`, `decision`, `client_ip`), newest first.
  Each row shows the time, node, method, path, client IP, verdict, matched rule, and score. Click a row
  to open the **drill-down**. The address of an event is its own, so it is safe to share. A link by
  request id (`/events/req-…`) works too; if several events have that id, the page asks which one. That
  happens only with nodes older than 1.0.12, which reuse their ids after a restart and on every node.
- **Event drill-down** — the full verdict for one request. The **Verdict Meter** shows the accumulated
  score as stacked per-rule contributions colored by severity, with the outcome flagged; below it, the
  request metadata and a **score breakdown** table listing every rule that contributed (module, rule
  id, severity, points). This is how you see *why* a request was blocked.
- **Captured request** (when [request capture](03-waf-configuration.md#request-capture) is on and you
  have the `ViewCaptures` permission) — the panel on the drill-down that shows *what* was blocked: the
  full request headers, cookies and body. It is **reveal-on-click** because the content may hold raw
  secrets and every reveal is written to the audit log. Once revealed it shows a redaction/truncation
  banner (which names were stripped node-side), the request line, headers/cookies tables, and the body
  with a **Text / Hex** toggle plus copy and download. If a capture has not arrived yet (it ships a
  moment after the verdict), was dropped under load, or the request was denied before inspection, the
  panel says so — use **Try again** for the timing case. A capture is shown only if its request
  id, method, path and time fit this event and no other stored one. With a node older than 1.0.12 it must
  also arrive within 5 minutes of its event, so keep the clocks of the nodes and of the control plane in
  sync. Two such nodes that deny the same method and path under the same id within 5 minutes can still be
  mistaken for each other while the log line of one is missing: before you use a capture as evidence,
  upgrade the nodes.
- **Alerts** — recently fired alerts (newest first) and the configured alert rules.

### Manage

- **Rules** — governed rule management: publish a new ruleset version, browse the immutable version
  history, roll back to an earlier version, and watch per-node convergence. Covered in
  [chapter 5](05-rule-management.md).

### Govern (admin)

- **Users**, **Tokens**, **Audit**, **Compliance** — covered in [Governance](06-governance.md) and
  [Compliance](07-compliance-and-siem.md). These appear only with governance enabled and only for
  admins.

### You

- **Account** — change your password and review/revoke your active sessions.

## Alerting

The alerting evaluator queries stored decision events on an interval and fires when a rule's
per-group count crosses a threshold within a window. Fired alerts are recorded, delivered to a
webhook, and shown in the Alerts view. A cooldown prevents the same `(rule, group)` re-firing too soon.

Opening a fired alert shows the denied events behind it: those in the rule's window ending at the
fire time that matched the rule's filters and belong to the fired group, each linking to the event
drill-down. The alert stores a snapshot of its rule's match, so editing or renaming the rule later
does not change which events it shows. Alerts fired before this snapshot existed use the rule as
currently configured (flagged in the view), or show no events if no rule of that name is left. The
listed count can differ from the alert's value when events arrived after the evaluation or have
been removed by retention. The page also shows whether the alert is still ongoing: how many matching
events of the group fall in the window ending now, and whether that is still at or above the
threshold (during the cooldown the evaluator does not fire again, so this is where you see it).
Webhooks carry the alert only, never the events.

`webhook_format` picks the body: `generic` (the default) posts the alert as JSON with its `id`, `slack`
posts the `{"text": …}` that Slack and Mattermost incoming webhooks expect. A Slack webhook URL is a
credential, so prefer the `WAF_CP_ALERT_WEBHOOK` env var to the file.

Set `[controlplane].public_url` to the address operators reach the dashboard at, and every alert
links to its page, `{public_url}/alerts/{id}`: a `url` field in the `generic` body, the URL at the end
of the Slack text, and `event.url` in the SIEM alert event. It is unset by default (no links), and must
be an http(s) base with no query or fragment.

```toml
[controlplane]
public_url = "https://waf-cp.example.com"
```

```toml
[controlplane.alerting]
enabled               = true
eval_interval_seconds = 30
webhook_url           = "https://hooks.slack.com/services/…"   # or env WAF_CP_ALERT_WEBHOOK
webhook_format        = "slack"                                # generic | slack

# >= 20 blocks from one client IP within 60s = a per-IP burst = attack signature
[[controlplane.alerts]]
name           = "block-burst-per-ip"
decision       = "blocked"     # optional filter
group_by       = "client_ip"   # none | client_ip | rule_id
window_seconds = 60
threshold      = 20
severity       = "critical"
cooldown_seconds = 300          # don't re-fire the same (rule, ip) within 5 min
```

## API

Everything the dashboard does is a same-origin HTTP API. `/healthz` and `/api/version` are public; the
static UI is public; every other route requires a session cookie or a bearer token. The full route
table is in the [control-plane README](../crates/waf-controlplane/README.md#http-routes). Notable
read endpoints:

| Endpoint | Purpose |
|---|---|
| `GET /api/cluster/status` | scraped nodes + last-seen |
| `GET /api/decisions/volume` | current per-decision totals |
| `GET /api/decisions/series?window_seconds=&bucket_seconds=` | denied counts over time (`bucket_seconds` ∈ {60,300,3600}, window ≤ 7d) |
| `GET /api/latency` | per-node p50/p95/p99 |
| `GET /api/events?…` | search denied events; each has its row `id` |
| `GET /api/events/rows/{id}` | full drill-down of one event |
| `GET /api/events/{request_id}` | the newest event with that request id |
| `GET /api/siem/status` | SIEM export cursor / lag / last delivery |

Next: [Rule management](05-rule-management.md).
