<!-- SPDX-FileCopyrightText: 2026 0x00spor3
     SPDX-License-Identifier: Apache-2.0 -->

# Control-plane UI redesign: backlog

Found while working on something else, and left out of that change. Evidence as in `BRIEF.md`.

| Finding | Evidence |
|---|---|
| Events rejected in the connection phase (`rate-limit`, `request-smuggling`) have no method, path or client IP: the node denies before it logs the `→ request` line that carries them. The operator sees "rate limit exceeded" but not who was limited, and an alert grouped by `client_ip` puts them all in one empty group. | Code. `crates/waf-proxy/src/lib.rs` (`run_connection` runs before `inspect_request`), `crates/waf-controlplane/src/ingest.rs` `correlate_line` |
| Requests refused because normalization failed (400) are logged as `normalization failed: rejecting`, which ingest ignores: they raise the "Rejected" total on Overview and never appear in Events. | Code. `crates/waf-proxy/src/lib.rs` `inspect_request`, `crates/waf-controlplane/src/ingest.rs` |
| Alerts at 1440 px: the Summary column is cut at the panel's edge and cannot be scrolled to. The table is not inside `.table-wrap`. | Observed. `routes/Alerts.tsx` |
| At 390 px a short page has an empty band between the navigation strip and the title bar. | Observed. `index.css`, `.app` below 820 px |
| `pass` in an imported rule does not mean "log only": a match adds to the score, as for `block`. It is documented for CRS files (`ARCHITECTURE.md`), but an operator who writes a `log,pass` rule in the editor gets no warning. | Code. `crates/waf-detection/src/crs/parse.rs` `parse_actions` |
| The WAF says nothing at `info` or `warn` about lines of a rule file it ignores (a typo in a file edited by hand). The node agent refuses such a text; a file it does not manage is not checked. | Code. `crates/waf-proxy/src/lib.rs` `load_crs_module` |
| The E2E fixtures and some Rust tests use the reason `anomaly score exceeded`, which the core never emits. | Code. `ui/tests/e2e/*.ts`, `src/ingest.rs`, `src/siem.rs`, `src/store.rs` |
| A client's own `x-request-id` header is forwarded next to the WAF's, so the backend receives two and may log the client's. | Code. `crates/waf-proxy/src/lib.rs` `forward_to_backend` |
| A log line delivered twice (log shippers promise at least once) is stored as two events: Events lists both, and alerts, inventory and compliance count both. | Code. `crates/waf-controlplane/src/ingest.rs`, `src/store.rs` `insert_decision_event` |
| On Windows two tests of `body_limit.rs` fail now and then (18 of 40 runs): the client gets an empty answer instead of the 400. Whether real clients lose it too is not known. | Observed. `crates/waf-proxy/tests/body_limit.rs` |
| With several control-plane replicas, a live notice reaches only the browsers connected to the replica that received the event. The others say "live" and see it at the next poll, up to 30 s later. | Code. `crates/waf-controlplane/src/stream.rs` (in-process channel) |
| Every tab on Events, Alerts or API Inventory holds one connection, also while hidden. Over HTTP/1.1 a browser opens about six per host, so a seventh such tab would hang. Not tried. | Code. `ui/src/stream.ts` |
| If the first request of the page fails (`/api/auth/config`), the sign-in page asks for an API token even with governance on. | Code. `ui/src/auth.tsx` |
| Rules at 390 px: the Versions table is cut after the Note column and cannot be scrolled to, so "Roll back to this" is out of reach on a phone. The table is not inside `.table-wrap`. | Observed. `ui/src/routes/Rules.tsx` |
| The API inventory reads all of `decision_events` at each refresh, with no time window, and holds one of the 8 database connections meanwhile. The page now waits as long as it takes; limiting the query by time is the real fix, and changes what the page counts. | Code. `crates/waf-controlplane/src/store.rs` `api_inventory` |
| With governance off, the 500 of the read, ingest and rule APIs still contains the text of the database error; without an API token anyone who reaches the port can read it. | Code. `err500` in `src/server.rs` and `src/rule_api.rs` |
