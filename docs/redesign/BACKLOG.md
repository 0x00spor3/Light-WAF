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
| The E2E fixtures and some Rust tests use the reason `anomaly score exceeded`, which the core never emits. | Code. `ui/tests/e2e/*.ts`, `src/ingest.rs`, `src/siem.rs`, `src/store.rs` |
