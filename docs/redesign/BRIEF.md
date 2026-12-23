<!-- SPDX-FileCopyrightText: 2026 0x00spor3
     SPDX-License-Identifier: Apache-2.0 -->

# Control-plane UI redesign: brief

Input for every redesign session. Findings refer to commit `3763025` (v1.0.10). "Observed" means
reproduced on a running control plane (Postgres, governance on, two scraped nodes, 460 seeded denied
events). "Code" means read in the source. Paths are relative to `crates/waf-controlplane/ui/src`
unless they start with `crates/`.

## Goal

1. **Phase 1, UX.** An operator can answer three questions without leaving the dashboard: is the WAF
   protecting us right now, why was this request denied, and is it safe to change the rules.
2. **Phase 2, UI.** Keep the current identity ("The Threshold": slate surfaces, teal signal, Verdict
   Meter, mono for data) and make the interface configurable per instance and per user.

Phase 1 does not restyle. Its only visual changes are accessibility fixes and new states.

## Users

| Role | Main job | Lands on |
|---|---|---|
| viewer | check status, read events | Overview |
| operator | triage alerts, investigate denied requests, publish rules | Alerts or Events |
| admin | the above, plus users, tokens, audit, compliance | Overview |

Token mode (governance off) is one shared, admin-equivalent bearer. There is no user identity there.

## Findings

### A. The dashboard says things that are not true (fix first)

| # | Finding | Evidence |
|---|---|---|
| A1 | With the control plane killed for 50 s, all four Overview panels still pulse "LIVE", both nodes stay green and no error shows. Poll errors are swallowed and `LiveIndicator` only checks that a load once succeeded. | Observed. `hooks/useApi.ts` (poll `catch`), `components/ui.tsx` `LiveIndicator` |
| A2 | A node that stopped answering scrapes is still green. The dot is hard-coded. | Observed. `routes/Overview.tsx:334` |
| A3 | After a publish, nodes still on the previous version show a green `applied`. The panel never refreshes by itself, although the docs say to watch it converge. | Observed. `routes/Rules.tsx` (`useApi(ruleNodes)` has no `pollMs`) |
| A4 | Events shows 100 rows out of 460 with no hint that the list is cut. | Observed. `routes/Events.tsx` |
| A5 | In "Traffic disposition" each denied slice is forced to at least 3 %, so 0.17 % denied is drawn as about 6 %, and blocked and rejected look equal when they are 3:1. | Observed. `routes/Overview.tsx:136-137` |
| A6 | The API Inventory page and unknown URLs are titled "Overview"; an unknown URL also renders Overview. | Observed. `components/Layout.tsx:23` (`TITLES` lacks `inventory`), `App.tsx:38` |

### B. Dangerous actions are too easy

| # | Finding | Evidence |
|---|---|---|
| B1 | Publishing replaces the whole managed `.conf`, but the editor opens empty with a one-rule placeholder. Publishing one rule over a 40-rule version left the cluster with 1 rule, with no diff and no confirmation. | Observed. `routes/Rules.tsx:20,30` |
| B2 | The text `this is not a rule` is accepted and becomes the current version. Nodes reject it, but only after it is live as "current". | Observed. `crates/waf-controlplane/src/rule_api.rs` `publish_version` |
| B3 | Changing a user's role applies on `<select>` change, with no confirmation or undo. | Code. `routes/Users.tsx:96` |
| B4 | A password reset uses `window.prompt`, so the new password is shown in clear. Other actions use `alert` / `confirm`. | Code. `routes/Users.tsx:122`, also Rules, Tokens, Audit, Compliance, Account |

### C. Investigation has dead ends

| # | Finding | Evidence |
|---|---|---|
| C1 | Filters are not in the URL. Open an event, press Back: the filter is gone (75 filtered rows became the unfiltered 100). Views cannot be shared or bookmarked. | Observed. `routes/Events.tsx:33` |
| C2 | On the event page the IP, rule, path and node are plain text. The only link is "← Events". | Observed. `routes/EventDetail.tsx` |
| C3 | There is no "top IPs / rules / paths", so the operator has to count rows. | Code. No such endpoint; `store.rs::top_rules_between` is used by compliance only |
| C4 | Volumes and latency are lifetime totals. A latency regression or a spike today barely moves them. Only one chart has a time range. | Code. `store.rs::decision_totals`, `lifetime_latency_buckets` |
| C5 | The Verdict Meter does not show the block threshold, the one idea it is meant to express. `scaleMax` is invented. | Observed. `components/ui.tsx:66` |
| C6 | In `mode = "detection-only"` the core logs `anomaly score threshold reached`, but ingest keeps only `request blocked` / `request rejected`. Events stays empty during tuning, when it is needed most. | Code. `crates/waf-controlplane/src/ingest.rs` `correlate_line`, `crates/waf-pipeline/src/lib.rs` `threshold_check` |
| C7 | There is no path from "this is a false positive" to an action. | Code |
| C8 | Alerts have no state (acknowledged, resolved). `ManageAlerts` exists in RBAC but is unused. | Code. `crates/waf-governance/src/rbac.rs` |
| C9 | SIEM lag, inventory drift and audit `details` exist in the API but are not shown. | Code. `/api/siem/status`, `inventoryDrift` in `api.ts`, `AuditRecord.details` |

### D. Accessibility

| # | Finding | Evidence |
|---|---|---|
| D1 | Table rows open on mouse click only: not focusable, no "open in new tab". | Observed. `routes/Events.tsx:142`, `Alerts.tsx`, `AlertDetail.tsx` |
| D2 | Buttons have no visible keyboard focus. `outline: none` covers them, the focus ring does not. | Observed. `index.css:142-147` |
| D3 | `--ink-faint` on the three surfaces measures 2.9 to 3.2:1. WCAG AA asks for 4.5:1 for small text. It is used for table headers and labels. | Measured. `index.css:23` |
| D4 | Fields have a placeholder but no label. | Code. Login, Events, Users, Tokens, Account |

### E. What blocks configurability

| # | Finding | Evidence |
|---|---|---|
| E1 | Colours live in two places: CSS variables and 34 hex literals in TS/TSX. Recharts does not see the CSS variables. | Code. `theme.ts` (21), `Layout.tsx` (6), `Overview.tsx` (6), `Account.tsx` (1) |
| E2 | One dark theme. `color-scheme: dark` and values such as `#0c0f16` are repeated inside rules. | Code. `index.css` |
| E3 | There is nowhere to store preferences: no table, no endpoint. | Code. `crates/waf-controlplane/migrations` |
| E4 | No `Content-Security-Policy` or other security header is sent. | Observed. `crates/waf-controlplane/src/server.rs` |
| E5 | Every `useLiveStream` opens its own SSE connection. A dashboard with many widgets needs one shared stream. | Code. `hooks/useLiveStream.ts` |

## Facts that save a wrong turn

- `decision_events` holds **denied requests only**. Never label a number derived from it "traffic".
- The threshold needs no core change: real `reason` strings read `anomaly score 6 >= threshold 5`, and
  `anomaly score threshold reached` carries `score`, `threshold` and `mode`.
- Alerts, SIEM, inventory and compliance all count `decision_events` rows as denied. Storing
  detection-only hits there would corrupt all four. Keep them apart.
- `SecRuleRemoveById` works on CRS rules only. Built-in rules (`sqli-union-select`, …) have no per-rule
  exclusion, so an "exclude this rule" button needs a core feature first. Until then the UI can prepare
  the report asked for by `.github/ISSUE_TEMPLATE/false_positive.yml`.
- The WAF mode and the threshold are not in `/metrics`.
- The control plane must not depend on `waf-core` (`BOUNDARY.md`, crate README), and `waf-detection`
  depends on it. Server-side rule validation is therefore an architecture decision, not a detail.
- `metric_rollups` and `latency_buckets` already store timestamped snapshots, so windowed volumes and
  latency are possible. They are counters: handle resets as `accumulate_metric_totals` does.
- `.claude/` is git-ignored. Shared instructions go in `CLAUDE.md` files or in `docs/`.
- E2E selectors depend on class names, headings and placeholders (`.whoami .role-chip`,
  `table.rows-hover tbody tr.clickable`, `.verify-banner.ok`, "Decision volumes").

## Constraints

- No UI kit, few direct dependencies, `npm run audit:gate` stays green. A new runtime dependency needs
  a written reason and the maintainer's yes. Prefer native `<dialog>`, `popover`, CSS grid.
- Both auth modes keep working. RBAC is enforced by the server; hiding a control is never the guard.
- Existing API routes and fields keep working. Changes are additive.
- New config is default-off or keeps today's behaviour, is documented in the sample TOML, and is
  validated at load. New migrations only; never edit an applied one.
- Captured requests stay behind reveal-on-click, and the audit notice stays visible.
- Everything works offline: fonts and assets stay bundled, no third-party requests.
- Code, comments, UI text and repo docs in English. SPDX headers. `git commit -s`. No `cargo fmt`.

## UX principles

1. **Say when you do not know.** Every live number has four states: fresh, stale, failed, empty.
2. **Every value is a pivot.** IP, rule, path, node and decision filter in one step, everywhere.
3. **The URL is the view.** Range, filters, sort and open item survive reload, Back and sharing.
4. **Show the consequence before the action.** Diff, count and target nodes before a publish.
5. **Explain the verdict.** Score, threshold, rules, and what to do next, on one screen.
6. **Keyboard first.** Whatever the mouse does, the keyboard does, with visible focus.

## Configuration model (phase 2)

Highest wins: URL → user → instance → built-in default. An instance can lock a key.

| Level | Stored in | Holds |
|---|---|---|
| URL | query string | range, filters, sort, open item |
| User | Postgres when governance is on, `localStorage` in token mode | theme, density, time zone, landing page, columns, saved views, dashboard |
| Instance | `[controlplane.ui]` in the TOML | name, logo, accent, default theme, default dashboard, locked keys |
| Built-in | code | complete, valid defaults |

One versioned schema, validated on both sides. An unknown or invalid key falls back to the level below
and never blanks the page.

**Not configurable, on purpose:** free CSS, HTML or JavaScript; removing stale or failed states;
removing audit notices; any palette that fails contrast or makes blocked, rejected and allowed
indistinguishable, including for colour-blind users.

## Definition of done, every PR

- `npm run build` and `npm run e2e` pass, and the output is shown.
- New behaviour has a test that fails without the change.
- Screenshots of the changed screens at 1440 px and 390 px, with data, empty, and with the API down.
- `docs/04-control-plane.md` or `docs/05-rule-management.md` updated when behaviour changes.
- One concern per PR. Anything else found goes to `docs/redesign/BACKLOG.md`.
