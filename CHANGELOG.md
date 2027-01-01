# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/) — from 1.0.0 the public API (`WafModule`,
`StateStore`, `TlsCertSource`, `ProxyBuilder`, the config schema) is covered by it.

## [Unreleased]

Before you upgrade the node agents, check that the live ruleset passes the stricter validation below:
`docs/05-rule-management.md`, "Upgrading agents to 1.0.12". On Kubernetes a new pod whose agent refuses
the live version runs without managed rules.

Request ids are longer and look different (`req-<process>-<counter>`), in the logs and in the
`x-request-id` sent to the backend: change anything that parses them. During a rolling upgrade of a
control plane with several replicas, those still on the old version cannot store captured requests.
The two can be upgraded in any order; the nodes are what makes the ids unique.

The control plane now sends a content security policy. The dashboard can no longer be shown inside
another page (`iframe`), and a script or style that a proxy adds to it is blocked.

### Fixed
- Dashboard: with the control plane stopped, every panel still said "live" and showed old data as current.
  Failed refreshes were ignored. Now one bar says since when the control plane has not answered; a panel
  that fails alone says so itself, with the time of its data and a retry, and statuses lose their colour.
  Also:
  - "live" appears only on the pages that the live stream refreshes, while it is connected. The other
    panels show when they were last updated;
  - a session that ended says so and offers to sign in again; before, the pages just stopped updating;
  - the Rules page and "still above threshold" on an alert refresh by themselves;
  - on Events, a late answer to the previous filter could replace the rows of the new one;
  - API Inventory showed 0 endpoints when it could not load them.
- Control plane, governance on: when the database could not be asked about a session or a service token,
  the answer was 401, as if the caller had signed out. It is now 500. Agents with a service token log
  `HTTP 500` during a database outage. The text of a database error, which can name users and tables, is
  no longer in the answers of sign-in and governance: it is in the log of the control plane.
- Control plane: "Sign out" showed the sign-in form even when the session had not been ended, so whoever
  reloaded the page was signed in again. It now says that it failed, and can be tried again;
  `POST /api/logout` answers 500 if the session could not be deleted.
- Control plane: a request waits at most 5 s for a database connection, no longer 30. With the database
  down, or all 8 connections busy, the error comes sooner. At start it still waits 30 s.
- Request ids started from 0 in every process, so two nodes, or one node before and after a restart, used
  the same ones. In the control plane:
  - clicking an event could open another node's request;
  - an event could show the captured request of another one;
  - an event could get the path and the client IP of another node's request;
  - after a restart, a capture whose id was already stored was dropped.

  An id now starts with a random part that each process draws at start. In the control plane every event
  opens by its own row. A capture is shown only when its id, method, path, time and, if it was sent, its
  node fit that event and no other stored one. This also covers nodes that are not upgraded yet: for those the time is the
  capture's arrival, and one that came more than 5 minutes from its event is not shown. Migration
  `0010_capture_identity`.
- Node agent: a ruleset with a typo could remove managed rules and still be reported as `applied`. The
  parser ignores directives it does not know, so `this is not a rule` was a valid ruleset with no rules,
  and a rule written `SecRul …` was lost. The documentation said the WAF's reload was a second check; it
  is not, it loads the rules it understands. The agent now refuses the version, with the line numbers, and
  the WAF keeps its rules. It refuses:
  - unknown directives, including those of ModSecurity that this engine does not support;
  - two rules with the same id;
  - `allow`, which does not let a request through here but adds to its score;
  - an unknown `severity`, which counted as `WARNING`;
  - `chain` with no rule after it, which matched without its last condition: "POST and …" blocked every
    POST;
  - a version with no rules, unless it has the line `# allow-empty-ruleset`.

  Directives that do nothing here (`SecMarker`, `SecRuleUpdate…`, …) and a `SecRuleRemoveById` that
  matches nothing are accepted, and reported as warnings next to `applied`.
- Node agent: after a rollback from a rejected version the node stayed `rejected` for good. After a
  rollback from a version whose reload had failed, that version stayed in the managed file.
- Node agent: a control plane that accepted the connection and never answered stopped the polling. A
  request now ends after 30 s.
- Imported rules: `SecRuleRemoveById` with a wide range (`1-4000000000`) used memory for every id in it,
  and could exhaust it.

### Added
- Control plane: `Content-Security-Policy` (own files only, nothing inline, no framing),
  `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy` on every answer, and
  `Cache-Control: no-store` on the API. `Strict-Transport-Security` is left to whoever terminates TLS.
- Control plane API: `GET /api/events/rows/{id}` and `/capture`, the filter `request_id` on
  `GET /api/events`, and the row `id` on every listed event. The routes by request id still work, for the
  newest event with that id. In the dashboard an old link by request id asks which event is meant when
  there are several. The audit entry of a viewed capture names the event and the node.
- Node agents report on every poll, with their interval, and `waiting` while nothing is published.
  `GET /api/rules/nodes` has the new fields `poll_interval_seconds` and `silent`, and the Rules page shows
  `agent silent` after four missing reports. An older agent works as before; its silence is unknown.
  Migration `0009_node_report_interval`.
- `waf_detection::crs`: `CrsModule::issues()` and `parse::parse_with_issues` list the text that loads but
  does nothing, or not what it says. What the WAF loads does not change.

### Changed
- Container images: the runtime base is now `distroless/cc-debian13` (was `cc-debian12`, which
  distroless no longer updates). CVE-2026-84782 (`libssl3`) and CVE-2026-136270 (`libc6`) are gone
  from the images and from `.trivyignore`. CVE-2026-146838 (`libc6`) stays accepted there, with its
  justification: Debian 13 has no fix yet. The reference now has a tag next to the digest, so
  Dependabot can update it.

## [1.0.11] — 2026-12-22

A security release. Any client that opened as many connections as the WAF may have open files,
without sending a byte, stopped the process and dropped every connection; with a limit of 1024 open
files, about 1010 idle keep-alive clients did the same. The WAF now stays up and accepts again as
soon as connections close. Every deployment should upgrade (see Security). While the open files are
all taken, new connections and health probes still wait: limit connections on the load balancer. At
startup the binaries raise their soft limit on open files to the hard limit. A cleartext connection
that sends nothing is now closed after `header_read_timeout_ms` (see Changed); an unfinished TLS
handshake and an idle h2 connection are still not timed out. Signed WASM plugins can also use
post-quantum SLH-DSA signatures (see Added), and dependencies are updated. Detection does not
change. No configuration or public API change.

### Security
- Denial of service: running out of file descriptors stopped the process. Any error of `accept`
  ended the proxy's accept loop, so a client that opened as many connections as the process may have
  open files, without sending a byte, made the WAF exit and dropped every connection. Ordinary
  traffic could do the same: with a limit of 1024 open files, about 1010 idle keep-alive clients were
  enough.
  - Now a failed `accept` is retried: at once when only the pending connection failed, after 50 ms
    when the process is out of descriptors or memory, or the error is unknown. Open connections are
    served meanwhile. Only an unusable listening socket ends the process, with an error, after a
    drain of at most 30 s.
  - The metrics and health listeners share the same logic. They retried without a pause, and used
    more than two CPUs between them while the process was out of descriptors.
  - `waf` and `waf-enterprise` raise their soft limit on open files to the hard limit at startup, and
    log both.
  - Measured on the release images with a limit of 1024: 1.0.10 exited at about 1010 connections; now
    it keeps answering the connections it has, uses under 1% of a CPU, and accepts again within
    11 ms of the others closing.
  - Known residual: while the descriptors are all taken, new connections wait, and so do the health
    probes, so an orchestrator can restart the WAF. With a high limit on open files, memory runs out
    first. Limit connections on the load balancer (docs/08-operations.md).
  - Affects 1.0.10 and every earlier release, from 0.1.0.

### Added
- Metric `waf_accept_errors_total{reason="connection|resources|other|listener"}`: failed `accept`
  calls on any listener of the process. The log has at most one line per listener every 10 s, with
  the number of errors since the last.
- Signed WASM plugins (`waf-wasm-signing`): minisign signatures made with SLH-DSA (post-quantum) are
  accepted, besides Ed25519. Existing Ed25519 keys and signatures stay valid. `trusted_keys` may mix
  both; a signature verifies only under a key of its own algorithm. Comes with `minisign` 0.10 → 0.11.

### Changed
- `hyper-util` 0.1.22 treats a new cleartext connection as HTTP/1 until it shows otherwise. A
  connection that sends nothing is now closed after `header_read_timeout_ms` (measured: 33 s at the
  default 30 s; 1.0.10 never closed it), but costs more memory: 25 000 of them opened at once get a
  512 MiB container OOM-killed, against 57 000 with 1.0.10.
- `wasmi` 2.0.5 → 2.0.6 (the exact pin in `waf-wasm`).
- Schema enforcement: `jsonschema` 0.65 → 0.66.
- Dependency updates: `tokio` 1.54.2, `rustls` 0.23.49, `serde` 1.0.230, `serde-saphyr` 3.1.0,
  `apollo-compiler` 1.33.2, `aws-sdk-route53` 1.141.0; dashboard `vite` 8.4.3, `react-router` 8.5.4,
  `@playwright/test` 1.66.0; new digest of the ClusterFuzzLite base image.
- Dev/test profile: `minisign` and `sha2` build at `opt-level = 3` in `dev`/`test`, because SLH-DSA
  signing in the tests takes seconds per signature without it. Release builds are unaffected.

## [1.0.10] — 2026-12-21

A security release. It closes denials of service that any client could cause with the default
configuration, at every paranoia level: one crafted 1 MB body cost up to 20 s of CPU, now
0.12-0.14 s; one oversized body, or many bodies never completed, could get the process killed for
lack of memory; HTTP/1 request heads sent a byte at a time held connections open forever. Every
deployment should upgrade (see Security). Large requests are now inspected on their own threads, so
an expensive body no longer delays small requests and health probes. The new limits are on by
default and change some answers: an overloaded WAF in blocking mode answers 503 with
`Retry-After: 1`, a request body that arrives too slowly gets 408, and an HTTP/1 connection idle for
30 s is closed. Check them before upgrading if clients upload slowly or use long-lived gRPC client
streams (see Changed). Connections that send nothing are still not timed out, and the backend's
response is still buffered whole. Detection does not change. New `[inspection]` section and
`[limits]` keys; the public traits do not change.

### Security
- Denial of service: one request could hold a worker thread for up to 20 s at every paranoia level,
  PL1 included, with the default 1 MiB `max_body_size`. A body made of a random mix of the short
  tokens that the detection rules look for (quotes, brackets, operators, keywords) was enough.
  - Cause: the content prefilter compiled all its rules into one automaton, and so did each
    module. On such a value the half-matched states of the rules multiply, the `regex` crate's
    lazy-DFA cache overflows again and again, and the crate falls back to an engine about 1000
    times slower. No single rule is slow alone.
  - The inspection runs on the proxy's async workers, so a few such requests in parallel could
    stop it from answering anyone.
  - The slowdown outlived the request: the automaton's cache stayed degraded, and the ordinary
    requests after it cost up to 16 times more.
  - Now the rules are split at their top-level alternatives and packed into small groups, each
    with its own automaton, chosen so that none overflows. If one still does, its patterns are
    scanned one by one, with the same result. A degraded cache is never reused.
  - Measured on the release images with two CPUs, for the worst 1 MB body we found: **18-20 s →
    0.12-0.14 s**, at every paranoia level. An ordinary 1 MB request right after it: 2.1 s →
    0.04 s at PL1, 3.6 s → 0.03 s at PL3. The worst body for the fixed version costs 0.22 s.
  - Ordinary text gains too: real prose and source code overflowed the same cache. The prefilter
    now reads it at 14-23 ms per MB at PL1, against 265.
  - Detection does not change: the same rules match with the same scores on 3687 of 3687 (corpus
    case, paranoia level, path) results, and 0 of 816 gotestwaf requests differ.
  - Residual cost: a hostile 1 MB body still costs 0.1-0.2 s of CPU, against 0.03-0.04 s for
    ordinary text. It no longer delays other requests: large requests are now inspected off the
    async workers (see Changed). Text that repeats the same
    few words is scanned by the prefilter at 7 ms per MB instead of 1.3. Where no endpoint needs
    large bodies, a lower `max_body_size` reduces the cost in proportion.
  - Imported CRS files (`[crs]`) use the same scan with the same fallback. With 30 SQL injection
    rules of OWASP CRS 4.30 in one bucket, 1 MB costs 0.4 s instead of 3. Rules that use a
    Unicode `\b` are still slow on non-ASCII text (ARCHITECTURE §7).
  - The new test `waf-detection/tests/dfa_cache_budget.rs` generates hostile bodies from the
    rules themselves and fails when a group overflows. A new rule needs a row in
    `waf-detection/src/scan_groups.rs`; ARCHITECTURE §7 explains how to add one.
  - Affects 1.0.9 and every earlier release, from 0.1.0.
- Denial of service by memory: the request body was read whole before it was compared with
  `max_body_size`, so a client could make the proxy buffer as much as it sent. Eight requests of
  64 MiB in parallel took the WAF from 12 to 624 MiB (522 MiB still held afterwards), each then
  refused with a 400.
  - Now reading stops past `max_body_size`, and a declared `Content-Length` over it is refused
    before anything is read. Same 400 as before under `on_parser_limit = "fail_closed"`.
  - Under `on_parser_limit = "fail_open"` such a body is still forwarded uninspected, as before,
    but streamed to the backend instead of buffered.
  - Still buffered whole: the backend's response (as large as the backend sends, for at most
    `upstream_timeout_ms`). Headers and trailers stay within hyper's limits.
  - Affects 1.0.9 and every earlier release.
- Denial of service by memory: request bodies being read had no bound across requests and no time
  limit. Each request may hold up to `max_body_size` until its body is complete; h2 lets a client
  open 200 streams per connection, and nothing limited the connections. A client that sent each
  body but its last byte and then waited made the WAF hold `connections x streams x max_body_size`
  for as long as it liked: on a 6 GiB container, 32 h2 connections (or 6400 h1 ones) got it
  OOM-killed in under 30 s. Latency stayed normal until the kill.
  - Now a process-wide budget bounds the request-body bytes held (`[limits] body_budget_bytes`;
    absent: a quarter of the container's memory limit, at most 256 MiB). It counts body bytes,
    not the process's memory: each connection costs more (see What it still costs). A body is
    charged as it arrives; an HTTP/1 body also pays for its next chunk before it is read (every
    read of a client connection is capped at 64 KiB for that), so a request waiting for room
    holds no chunk of its body it has not paid for; an h2 body pays for each frame once received,
    so a stream that sends no data holds nothing. No room within `body_budget_wait_ms` (2 s): **503 with `Retry-After: 1`** in
    blocking mode; in detection-only mode the request is forwarded uninspected, its body streamed.
  - A body must also keep a minimum pace: an average of 4 KiB/s once 5 s have passed
    (`body_min_rate_bytes_per_s`, `body_min_rate_grace_ms`), never 30 s without data
    (`body_idle_timeout_ms`), and an HTTP/1 body must start within 2 s of its head
    (`body_first_byte_timeout_ms`). Too slow: **408** in blocking mode, the rest streamed
    uninspected in detection-only. Without it, a client could keep the budget full for free.
  - While a request waits for room, the pace is higher: the body holding budget at the lowest
    average rate is cut if that rate is under 32 KiB/s and its grace period is over
    (`body_pressure_min_rate_bytes_per_s`), one at a time, until the waiting requests fit. A body
    already read whole (waiting for inspection, inspected, forwarded) is never cut, and with no
    one waiting only the 4 KiB/s minimum applies. Same answers as the minimum rate (408, or
    streamed uninspected in detection-only, where the cut body's room is freed once what it read
    is handed to the backend).
  - Measured on this version (two CPUs, 6 GiB limit, 256 MiB budget, 1 MiB bodies sent but for
    their last byte and held 45 s): h2 32 connections x 200 streams peak at 361 MiB of WAF
    memory, h1 6400 connections at 640-692 MiB, of which 239-255 MiB are the kernel's receive
    buffers of the connections waiting for room. No OOM kill. Small requests p99 7.1 ms or less,
    health probes 10.8 ms or less, during each attack.
  - Once a request is inspected, its normalized copies are released before the backend
    round-trip instead of living until the response: 40 benign 1 MB JSON bodies waiting for a
    slow backend take 93-114 MiB of WAF memory (measured).
  - What it still costs (measured, 64 MiB budget, `max_body_size` 1 MiB, two CPUs, legitimate
    300 KB uploads at 2/s for 480 s):
    - Bodies sent but for their last bytes and held, from 64 connections that reconnect when
      cut: 960 of 960 uploads pass (p50 0.19 s). The attacker sends 2010 KiB/s to keep the budget
      full, each body cut after 32 s. With the minimum rate alone
      (`body_pressure_min_rate_bytes_per_s = 0`), 378 KiB/s was enough and 13 of 960 passed.
    - An attacker that gives each body up after 28 s, before it can be cut, and starts another,
      still denies: 103 of 960 passed, for 2394 KiB/s of upload. In general holding the budget
      against waiting requests costs about `budget x 32 KiB/s / max_body_size`.
    - Request heads that declare a body and send one byte of it keep the budget nearly full too,
      with about `budget / 64 KiB / grace` requests per second (measured: 223 requests/s from
      1100 connections, 22 KiB/s; 34 to 39 of 60 uploads passed, 29 to 43 without the pressure
      rate);
      heads with no body byte, 500 requests/s from 1100 connections, let 60 of 60 pass.
    - Memory outside the budget, per connection that sends a large body: the WAF's own memory
      beyond the bytes the budget counts (hyper's read buffers past what is charged, connection
      and task state, memory the allocator keeps after refused connections; measured with
      connections holding 1 MiB bodies: 160 to 190 KiB 25 s into an attack of 32 to 256
      connections, 280 to 320 KiB after 90 s at the numbers below), plus the kernel's socket
      buffers of the connections waiting for room. With the automatic budget and such an
      attacker for 90 s, a 256 MiB container survived 208 connections (224 got it OOM-killed),
      512 MiB 448, 1 GiB 1088 (`docs/03-waf-configuration.md` has the table). Until the WAF
      limits connections itself, limit them on the load balancer in front of it.
    - Known residual: a legitimate upload slower than 32 KiB/s can be cut while others wait for
      room, and in a budget kept full a slow upload gets 503 whatever its rate. An HTTP/1 upload
      stays paid 64 KiB ahead of what it received, so it needs new room as it reads, and its 2 s
      of waiting count over the whole body. Measured during the held-bodies attack above (the
      attacker sending 2010 KiB/s): 300 KB at 8, 16 and 40 KiB/s got 503; with no one waiting,
      at 8, 16, 24 and 40 KiB/s, 200. Not fixed in this release.
    - Every read of a client connection is capped at 64 KiB: large HTTP/1 uploads are up to 14%
      slower (see Changed).
    GET requests are never affected. With `[network] trusted_proxies` set behind a load
    balancer, `body_budget_per_client_bytes` (off by default) caps what one client (an IPv6 one
    by its /64) may hold.
  - A legitimate upload at the minimum rate completes, whatever `max_body_size`, as long as no
    one waits for room: it is an average, not a total time.
  - Affects 1.0.9 and every earlier release.
- Slowloris on request heads: hyper's 30 s HTTP/1 head timeout never applied, because it needs a
  timer and none was set, so a client could keep connections open forever by sending headers a
  byte at a time. It is now set (`[limits] header_read_timeout_ms`, 30 s); it also closes a
  keep-alive connection idle that long between two requests. Not covered yet: a connection that
  sends nothing at all, an unfinished TLS handshake, an idle h2 connection. Affects 1.0.9 and every earlier release.

### Changed
- Requests are inspected off the async workers when they are large (`[inspection]`, on by
  default). Inspection costs CPU in proportion to the request: up to ~0.3 s for a hostile 1 MiB
  body. It ran on the tokio workers, one per CPU, so a few such bodies in parallel delayed every
  other request: on two CPUs with four of them, small requests waited up to 18 s at p99 and
  health probes up to 5 s.
  - Up to 4 KiB of path, query, headers and body: inline, as before. Up to 64 KiB: a medium lane
    of threads. Above: a large lane, one thread per CPU. Two lanes, so a form of a few dozen KB
    never waits behind 1 MiB uploads.
  - Measured on the release image, two CPUs, four hostile 1 MB bodies in parallel (p99, before →
    after): small requests 16.9 s → 4.3 ms, health probes 1.3 s → 5.7 ms, a 35 KB form 1.6 s →
    10 ms. With 32 in parallel: 27.7 s → 2.8 ms, 25.6 s → 3.8 ms, 26.0 s → 9.6 ms. The hostile
    bodies themselves are not faster (the CPU is the limit): 6-8% fewer of them complete, now
    that the other requests get their share.
  - Ordinary traffic: maximum throughput -1.0% / 0.0% / -1.0% (bench GET, POST, attack), same
    latency; 0 of 816 gotestwaf requests differ.
  - A lane full for more than `queue_timeout_ms` (2 s), or with `max_queue` (256) requests
    already waiting: **503 with `Retry-After: 1`** in blocking mode, never forwarded uninspected.
    In detection-only mode the request is forwarded uninspected, with an `inspection skipped`
    warning, never a 503. Large legitimate uploads share the large lane with an attacker's
    bodies, and so can get the 503 under such an attack.
  - The lanes also bound memory: at most one set of scan caches per running inspection, as
    before (32 hostile bodies in parallel: 138 MiB, against 166 MiB before). Uncapped, they took
    669 MiB.
  - New metrics: `waf_inspection_queue_depth`, `waf_inspection_in_flight`,
    `waf_inspection_threads`, `waf_inspection_queue_wait_seconds`,
    `waf_inspection_rejected_total{lane,reason,action}`, `waf_inspection_inline_total`, and the
    decision `overloaded` in `waf_requests_total`. The Helm chart's dashboard shows it, and its
    PrometheusRule has an alert for it.
  - `Config` has a new `inspection` field (a new section, as `tls` was added) and
    `waf_core::InspectionConfig` is new. No other public API change.
- `[limits]` has new keys, on by default: `body_budget_bytes`, `body_budget_per_client_bytes`
  (off), `body_budget_wait_ms`, `body_min_rate_bytes_per_s`, `body_min_rate_grace_ms`,
  `body_pressure_min_rate_bytes_per_s`, `body_idle_timeout_ms`, `body_first_byte_timeout_ms`, `header_read_timeout_ms`,
  `h2_max_concurrent_streams` (see Security).
  - h2 clients may open 100 streams per connection instead of hyper's 200 (RFC 9113 recommends at
    least 100).
  - Request bodies slower than 4 KiB/s on average (after 5 s), silent for 30 s, or (HTTP/1) with
    no first byte 2 s after the head, are cut: 408; so are bodies slower than 32 KiB/s on average
    (after 5 s) while the budget is full and another request waits for room. Long-lived
    streaming requests (gRPC client streaming) were already read whole before inspection and are
    subject to the same pace: turn both rates off (`body_min_rate_bytes_per_s = 0`,
    `body_pressure_min_rate_bytes_per_s = 0`) and raise `body_idle_timeout_ms` for them.
  - Every read of a client connection hands over at most 64 KiB. A 32 MiB HTTP/1 upload, median
    of 21 runs on the bench host (run-to-run spread there up to 30%), against no cap: 14% slower
    in plain text and over TLS with no added latency, 6% slower in plain text and 1% faster over
    TLS with 10 ms of round-trip time; h2 within the spread. Request heads are not affected
    (hyper's own 408 KiB head limit is unchanged).
  - Idle HTTP/1 keep-alive connections are closed after 30 s.
  - The startup log line `request-body budget` gives the budget and where its size came from;
    a budget above half the container's memory limit, or holding fewer than 16 bodies of
    `max_body_size`, is warned about.
  - Contradictory values are refused at load with `LoadError::InvalidLimits` (new variant of the
    `#[non_exhaustive]` enum): a budget or per-client share between 1 and `max_body_size`,
    `h2_max_concurrent_streams = 0`, a minimum rate with no grace period. `Proxy::bind` refuses
    them too. Budget and stream limit apply at startup (a reload warns); the rest follows a reload.
    A reload that raises `max_body_size` to the budget fixed at startup or above is refused (such
    bodies could never get room), and the running configuration kept.
  - New metrics: `waf_body_budget_bytes`, `waf_body_budget_in_use_bytes`,
    `waf_body_rejected_total{reason="budget|client_share|min_rate|idle|first_byte|pressure",action}`; the 503s count
    as `decision="overloaded"`, the 408s as `bad_request`. The Helm chart's dashboard shows them,
    and its PrometheusRule has three alerts (`WafBodyBudgetRefusing`, `WafBodyBudgetNearlyFull`,
    and `WafBodyBudgetPressureCuts` for cuts under pressure sustained 15 minutes, threshold
    `bodyBudgetPressureCutRate`).
  - `waf_core::LimitsConfig` has the matching fields (it is `#[non_exhaustive]`). No other public
    API change.

## [1.0.9] — 2026-12-17

A security release. Request bodies of non-ASCII text (accented Latin, CJK, invalid bytes) were very
slow to inspect: with the default 1 MiB `max_body_size`, one request could cost about 6 s of CPU at
paranoia level 3, a denial of service. The same text is now scanned in 1.2-1.9 ms per MB per rule
set. It also closes detection bypasses that worked at every paranoia level: in SSRF, an invisible
character or an ideographic full stop in the host name (`http://local\u{200D}host/`); in XSS, an
attribute breakout with an event handler outside the known names (`" onpageshow=print()`),
`javascript: (alert)(1)`, and an invalid byte inside the JavaScript. Every deployment should upgrade
(see Security). A SQL line comment no longer ends at an invalid byte, so `1 UNION#x%FFSELECT 1`,
which a database reads as `1 UNION`, is no longer blocked (see Changed). `Dockerfile.enterprise` can
no longer package a stale binary from the build cache (see Fixed), and the image now carries its
build identity. No configuration or public API change.

### Security
- SSRF detection: an invisible character inside a host name evaded `ssrf-loopback`,
  `ssrf-private-ip` and `ssrf-cloud-metadata`, at every paranoia level
  (`http://local\u{200D}host/`, `http://127.0.0\u{00AD}.1/`,
  `http://169.254.169\u{FEFF}.254/`). The lookup deletes it and reaches the internal address.
  - Verified against a local listener, the request arrived as `localhost` / `127.0.0.1`:
    - through Node `fetch` / `http.get`, .NET `HttpClient` and Windows curl, for SHY, CGJ,
      the variation selectors, ZWSP, WJ, BOM and the Mongolian free variation selectors;
    - through Windows curl and Python's `socket.getaddrinfo` for ZWJ / ZWNJ too.
  - From their source, Rust `url`, Go `net/http` and curl with libidn2 delete the same
    characters.
  - Same for the ideographic full stops U+3002 / U+FF61, which every IDNA variant maps to a
    dot: `http://127\u{3002}0\u{3002}0\u{3002}1/` is `127.0.0.1` to a browser or to Node.
  - The `ssrf` module now also matches each value the way a host-name lookup reads it. The
    characters that RFC 3454 B.1 or UTS #46 delete are removed, and the label separators become
    `.`. The content prefilter tests the same copy. It is scanned alongside the original value,
    only by the SSRF rules.
  - Persian ZWNJ, emoji ZWJ sequences, German soft hyphens and real IDN names stay clean.
    No existing corpus outcome changes.
  - Header values are still out of scope: the `ssrf` module reads none, the plain
    `localhost` neither.
  - The new corpus table `ssrf_idna` covers every character at the start, middle and end of the
    name, on query, form, JSON and multipart.
  - Affects 1.0.8 and every earlier release.
- XSS detection: an invalid byte inside the JavaScript of a `javascript:` URL or of an event
  handler hid it, at every paranoia level. Examples: `javascript: (x="%FF",alert)(1)`,
  `javascript: (al%FFert)(1)`, `" onpageshow=a%FF;print()`.
  - The normalizer turns an invalid byte into U+FFFD, and the multipart fallback text used the
    same U+FFFD for a framing line break. So the rules ended a value there, while a browser
    reads U+FFFD as a character, inside a JS string. A decoder that drops invalid bytes (PHP
    `ENT_IGNORE`, `iconv //IGNORE`) removes it.
  - The fallback text now writes its own marker, U+FFFE, for framing line breaks. Rules end a
    value at the marker only. The normalizer turns every U+FFFE it did not write into U+FFFD,
    so a client cannot write the marker. A guard test checks every surface and encoding.
  - Affects 1.0.8 and every earlier release.
- Denial of service: request bodies of non-ASCII text were slow to inspect. Accented Latin, CJK,
  or U+FFFD text cost seconds per MiB in the content prefilter, while ASCII text took
  milliseconds. The cause was the Unicode word boundary `\b` in the detection rules. On the
  first byte >= 0x80, the `regex` crate's lazy DFA gives up on the whole set, and the set is
  then scanned again on its PikeVM. One `\b` anywhere in a set was enough, and 50 rules had
  one.
  - 1 MB of benign non-ASCII text cost 3.5 s in the paranoia level 3 prefilter (2.1 s at
    PL1), against 1.3 ms for ASCII. A body that also holds one trigger token then runs every
    module's own set, which added 2.3 s. With the default `max_body_size` of 1 MiB, the worst
    case was **about 6 s of CPU per request** at PL3.
  - Every datapath set now scans the same text at 1.2-1.9 ms per MB, at every paranoia level.
  - The rules now use the ASCII word boundary `(?-u:\b)`. Four rules use the Unicode boundary
    written as a class (`(?:^|\W)` / `(?:$|\W)`): `rce-chained-command`, `sqli-stacked-query`,
    `mail-command-injection` and `sqli-time-based`. Without the class, French and Spanish
    prose such as `; idées`, `& catégories`, `; inserté` or a line starting with `Quité` would
    match, and `ſleep(` in a raw header would be lost.
  - `ssrf-private-ip` ends its last octet with an explicit class, so it keeps a non-ASCII
    final digit.
  - No existing corpus outcome changes: 0 of 5076 (case, paranoia level, path) results,
    scores and rules included.
  - The guard is `waf-detection/tests/dfa_cache_budget.rs`. It fails when a datapath pattern
    has a Unicode word boundary, when a set's lazy DFA gives up on Latin-1, CJK, U+FFFD or
    mixed text, or when such a scan exceeds the cost limit.
  - Imported CRS rules with `\b` have the same cost (ARCHITECTURE §7). They are out of scope
    here.
  - Affects 1.0.8 and every earlier release.
- SSRF detection: a zero-width joiner, a zero-width non-joiner, a combining grapheme joiner or
  a variation selector next to the host evaded `ssrf-loopback` and `ssrf-private-ip`. Examples:
  `http://localhost\u{200D}/`, `http://\u{200C}localhost/`, `http://127.0.0.1\u{200D}/`,
  `http://10.0.0.1\u{200D}/`.
  - Unicode counts these characters as word characters, so a Unicode `\b` found no boundary
    next to `localhost` or the IP.
  - IDNA2003 nameprep maps them to nothing, so the backend still reaches the loopback or
    private address. This is the lookup Python's `idna` codec and `socket.getaddrinfo` perform.
  - The ASCII word boundary of the denial-of-service fix above closes it. Six corpus Triggers
    pin it.
  - The same characters inside the word (`local\u{200D}host`) are closed by the SSRF entry
    above.
  - Affects 1.0.8 and every earlier release.
- XSS detection: two attack shapes reached the application at every paranoia level when the
  application reflects the value inside an HTML attribute or a URL.
  - An attribute breakout with no tag of its own: a quote that closes the application's
    attribute value, then an event handler outside `xss-event-handler`'s list of names
    (`" onpageshow=print()`, `'/onfocusin=print()`, `" x?y onbegin="print()"`). The handler
    then runs on the application's own element. The rule recognized out-of-list handlers only
    inside a tag it could see (`<body onpageshow=…>`). It now also takes a quote, optional
    whitespace or `/`, the same attribute walk, and the same live-body condition (a call, an
    assignment, an operator; a bare word or number such as `" online="yes"` runs nothing), at
    paranoia level 1.
  - A `javascript:` value with whitespace after the colon and a parenthesised callee
    (`javascript: (alert)(1)`, `(0,print)(1)`, ``(print)`1` ``, `(()=>print())()`).
    `xss-javascript-proto`'s start-of-value branch accepted whitespace after the colon only
    before an identifier. It now also takes a closed paren group (one inner level) followed by
    a call or a template, with U+FEFF counted as whitespace as in JavaScript.
  - Accepted false positives, pinned in the corpus: code with a string literal followed by a
    live `on…=` assignment (`s = "a"; online = poll();`), and prose with two paren groups right
    after `javascript: ` at the start of a value (`javascript: (ES6) (2nd ed.)`). One group,
    prose after a quote, Italian elisions (`l'online = …`), `data-*` attributes and JSON keys
    stay clean. Still open by design: a breakout from an unquoted attribute, a value reflected in
    attribute-name position, and callee groups nested deeper than one level.
  - A false positive this change introduced in malformed multipart is gone before release. The
    quote of the framing's own `name="f"` walked over the line breaks into a benign part value
    with a live `on…=` (an ERB template in LF-only or boundary-mismatch framing). The fallback
    text now marks framing line breaks with U+FFFE and the attribute walk stops there (the XSS
    entry above).
  - The bypasses are in the published 1.0.8 and every earlier release. Found by the adversarial
    fuzzer: the XSS PR gate baseline drops from 21 entries to 0.

### Changed
- SQLi detection: an invalid byte no longer ends a SQL line comment. `1 UNION#x` + `%FF` +
  `SELECT 1` was blocked as `UNION SELECT`: the line-comment collapse read U+FFFD as a line
  break. Databases end a comment only at a real one, so the statement is `1 UNION`. It is no
  longer blocked. LF, CR and the multipart fallback's framing marker still end the comment.
- `waf-adversarial` (offline tooling): the shrinker keeps the meaning of an attack feature, not
  only its shape. A tautology must be true according to S4's own constant evaluator, a set
  operation or a stacked `SELECT` needs a projection that reads as one, time and error-based
  functions need their arguments, a stacked statement its object: `… INTERSECT select()` and
  `… or NOT NULL` (FIX-9 D-5) are no longer minimized payloads. The G-1 test's payload is now
  `UNION/**/SELECT username` (was `UNION/**/SELECT`).
- `waf-adversarial` (offline tooling): new SQLi mutator S11 (`s11-glued-keyword`): removes the
  whitespace between a numeric literal and the keyword after it (`1UNION SELECT`, `1=2or 1=1`),
  the forms of M2 family 8, under a new assumption `postgres<=14`, which the SQLi PR gate now
  judges. The SQL lexer reads `1.` as one number and the skeleton marks a glued keyword
  (`GLUE`): SQL skeleton version 3, SQLi baseline regenerated (still empty).
- `waf-adversarial` (offline tooling): the PR gates record a fingerprint of their module's
  mutator registry (each mutator's id and declared forms, in order): adding, removing or
  reordering a mutator now asks to regenerate the baseline even with no lexer change. Both
  baselines regenerated: only their parameters changed, every entry is identical.
- Benchmark (tooling): every image is pinned by digest in `bench/.env`, which docker compose and
  `run.sh` both read: the third-party images, including the rolling `alpine:3.21`, and the
  default Light WAF image, now 1.0.8 (it was 1.0.4 in compose, 1.0.3 in the README). The
  BuildKit frontend of `Dockerfile.enterprise` (`docker/dockerfile:1`) is pinned by digest too.
  - `run.sh` pulls only the third-party images. Light WAF images come from the local store, and a
    published one is pulled only if it is missing.
  - `LIGHTWAF_IMAGE` replaces `LIGHTWAF_VERSION`, which still works.
- Benchmark (tooling): A/B mode, `run.sh --base IMG --candidate IMG`.
  - gotestwaf runs on both images, and the requests whose outcome differs are listed
    (`summary.md`, `gotestwaf/ab-diff.csv`). The performance runs still measure one image.
  - Before measuring anything, the run is refused when the two binaries have the same sha256, or
    when both images report the same clean source fingerprint. `--allow-same-build` is for
    control runs. Both identities are written to the results.
  - `bench/build-image.sh` builds an image from a source tree, with its commit and dirty flag.
- `Dockerfile.enterprise`: the image carries its build identity in
  `/usr/local/share/waf-enterprise/build-info`: version, source fingerprint, commit (`VCS_REF`)
  and dirty flag (`VCS_DIRTY`, new build arg, passed by `scripts/images/build.sh` and by the
  image workflow, where a clean checkout gives `false`).
  The file is written in the RUN that compiles, and the binary itself is unchanged.

### Fixed
- `Dockerfile.enterprise`: an image could contain another tree's binary. `target/` is a BuildKit
  cache mount and cargo decides freshness by mtime, so a tree older than the outputs a previous
  build left in the cache was linked from those outputs. The build now touches the copied
  sources in the RUN that compiles, with the cache mount `sharing=locked`: every workspace crate
  is recompiled (~25 s), and dependencies stay cached.
- Benchmark (tooling): `run.sh` stopped at `docker compose pull` with `manifest unknown` when the
  Light WAF image was built locally, because compose tried to pull it. The error was first
  blamed on the CRS tag, which can still be pulled.

## [1.0.8] — 2026-12-15

A security release. The native SQL injection module missed `OR` / `||` placed after an identifier
and followed by a constant predicate other than the short `OR 1=1` form (`admin or 1 IS NOT NULL`,
`x or(0x1)=(0x1)`, `admin||1=1`), so those attacks reached the application at every paranoia level
in an identifier or numeric context. Every deployment that relies on the native SQLi detection
should upgrade (see Security). It also fixes false positives of `sqli-tautology-or` /
`sqli-tautology-and` on text with quantities and prices ("2 or 3 = three", "4 or 5 = 5pcs"),
which was blocked at paranoia level 1 (see Fixed), and updates dependencies, among them `ecdsa`
0.17.1 (see Changed). The prefilter's lazy-DFA cache need stays well inside its 8 MiB budget; the
heap per cache grows slightly (about 305 MiB for the three caches on 8 cores, was about 295 MiB).
No configuration or API change.

### Security
- SQL injection detection: `OR` / `||` (MySQL's OR) placed after an identifier and followed by
  a constant predicate other than the short `OR 1=1` / `OR 1<2` form reached the application at
  every paranoia level, in an identifier or numeric context (`WHERE id = <value>`): `admin or 1
  IS NOT NULL`, `x or(0x1)=(0x1)`, `col or NOT 0`, `admin||1=1`, `name or'ab'='ab'`. The
  constant-predicate form of `sqli-tautology-or` (Critical, PL1) and `sqli-tautology-and` (PL2)
  was anchored on a quote, `)`, a number at the start of the value or another constant
  comparison, never on an identifier. It now also takes a whole identifier (`admin`, `t.col`;
  not a number) before `OR` / `||` (`AND` / `&&`), with the same predicate: `IS [NOT] NULL`,
  `IN`, `BETWEEN`, a comparison between literals (strings of at most 4 characters), in
  parentheses or not; `NOT <number>` only when what ends an injected predicate follows (end of
  the value, a comment, `;`, `)`), and a bare `TRUE` / `FALSE` only before a comment, because
  "whether or not 3 people", "returns false or true" and `opts.flag || false;` are text and code.
  The bypass is in the published 1.0.7 and every earlier release. Measured: no line added on the
  real-world prose and SQL-documentation sources used for the previous families; 2 lines of 2.79
  million lines of code (both for `AND`, paranoia level 2). Still open by design: a bare
  `TRUE` / `FALSE` at the end of the value (`x or true`) and `NOT 0` followed by more SQL. The
  prefilter's lazy-DFA cache need grows by about 150 KiB and is never cleared on the hostile
  inputs of its test; the heap per cache on the cache-churning input grows from 12.3 to 12.7 MiB
  (about 305 MiB for the three caches on 8 cores).

### Changed
- `waf-adversarial` (offline tooling): new ablated fixture A11 (`sqli-tautology-or` / `-and`
  before the fix below) and an engine test that searches every tautology seed (111: the
  hand-written ones, the corpus Triggers of the two rules, E-2-only seeds) with every SQLi
  mutator at PL1-3, driven by the rules before and after the fix, and evaluates every probe on
  both: none may be more open after it. The SQLi PR gate and its baseline are unchanged.
- `waf-adversarial` (offline tooling): new ablated fixture A12 (`sqli-tautology-or` / `-and`
  as after the fix above) and the same engine test for the second fix below, with seeds whose
  constant predicate has a numeric closing operand behind every anchor (116 seeds in all). The
  engine test is now one helper for both fixes.
- `waf-adversarial` (offline tooling): the SQLi PR gate has one more hand-written seed, `admin or
  1=1-- -` (numeric context): no gate seed had an identifier before `OR`. With it the baseline
  held 13 bypasses of the Security entry above; after the fix it is empty again (13 removed, 0
  added). Fixture A12 also backs two tests of that fix (the fixture misses every new corpus case,
  the search rediscovers the forms on it and the real pipeline blocks them), and four reviewed
  injection contexts are added for the new corpus cases.
- `ecdsa` 0.17.0 → 0.17.1 (security fix).
- `wasmi` 2.0.4 → 2.0.5 (the exact pin in `waf-wasm`).
- Operator: `kube` 5.2 → 5.3, `serde-saphyr` 2.2 → 3.0 (CRD dump).
- Schema enforcement: `jsonschema` 0.63 → 0.65.
- Dependency updates: `rustls` 0.23.48, `hyper` 1.13.1, `redis` 1.8.5, `rcgen` 0.14.12,
  `instant-acme` 0.8.6, `ahash` 0.8.17; dashboard `vite` 8.4.1, `@vitejs/plugin-react` 6.3.1 and
  the `@fontsource` fonts; new digest of the Rust base image of the container images and of
  ClusterFuzzLite. `rustls` 0.23.48 deprecates the `ring` provider (no post-quantum key exchange);
  the TLS listener keeps it, with the warning silenced, and the switch is tracked in #137.

### Fixed
- SQL injection detection, false positive: the short form of `sqli-tautology-or` (Critical,
  PL1) and `sqli-tautology-and` (PL2) — `OR` / `AND` then `=` between two numbers or single
  characters, or a comparison / `LIKE` between two numbers — matched when its right operand was
  only the start of a word or of a quantity. Text such as "Total 935 or 85.14 = same price",
  "2 or 3 = three" or "Weight 2 or 3 = 3kg" was blocked at paranoia level 1, and "5kg and 6 =
  six" scored at level 2. The right operand must now end a token (end of the value, or a
  character that cannot continue an identifier: space, punctuation, a quote, a comment). On
  100 000 generated lines of prices and quantities in text the two rules match 323 lines instead
  of 4 966; the comparisons left are of two whole numbers (`Pack of 81 and 65.83 = 602`). No
  attack the rules blocked before passes now: no corpus attack changes outcome, the SQLi PR gate
  and the reference fuzzer run are unchanged, and the engine test above finds no probe that is
  more open. Severity, paranoia levels and thresholds are unchanged; the prefilter's lazy-DFA
  cache need grows by 2 KiB.
- SQL injection detection, false positive: the longer form of the same two rules — after a
  quote, `)`, a number at the start of the value or another constant comparison, `OR` / `AND`
  then a constant predicate (`NOT 0`, `1 IS NULL`, `1 IN (1)`, `1 BETWEEN 0 AND 2`, `1 = 1`) —
  had the same defect in the operand that closes the predicate. "4 or 5 = 5pcs", "12 or 24 >
  20kg", `"Size M" or 3 = 3XL` and `"Winner" or not 1st place` were blocked at paranoia level 1.
  That operand must now end a token or be followed by a keyword glued to it (`1=1and 1=1` is
  still read as `1=1 AND 1=1` by PostgreSQL 14 and older, and is still blocked). On 100 000
  generated lines of quantities the two rules match 176 lines instead of 421, and no benign
  source gains a line. No attack the rules blocked before passes now: no corpus attack changes
  outcome, the SQLi PR gate and the reference fuzzer run are unchanged, and the engine test finds
  no probe that is more open among 1 022 786. The prefilter's lazy-DFA cache need grows by
  15 KiB.

## [1.0.7] — 2026-12-11

A security release. The native SQL injection module missed several families of SQL injection, and
they reached the application at every paranoia level: the set operators `INTERSECT` / `EXCEPT` /
`MINUS` and `UNION VALUES` / `UNION TABLE`; a keyword glued to a number (`1union select …`, read
as `UNION` by PostgreSQL 14 and older); numbers written as `.5`, `1.` or `1E+5`; and, at paranoia
level 1, an operator placed after a constant predicate in the middle of the value
(`x' and 1=0 union select …`). Every deployment that relies on the native SQLi detection should
upgrade (see Security). The prefilter's lazy-DFA cache need stays well inside its 8 MiB budget; the
heap per cache grows slightly (about 295 MiB for the three caches on 8 cores, was about 270 MiB).
The adversarial fuzzer and its SQLi PR gate get new seeds and a more accurate SQL lexer (see
Changed). No configuration or API change.

### Changed
- `waf-adversarial` (offline tooling): the PR-gate tests of the gate's own mechanics (a new
  fingerprint fails, the triage survives an update, a hand edit is rejected, the baseline is the
  union of its master seeds…) run on a fixture gate, the committed gate configuration on a rule
  table with the set-operator gap reopened, so they no longer need an open gap in the real WAF.
  The real gate stays on the real pipeline and is tested with an empty baseline. The oracles'
  rule sets get the datapath's 8 MiB lazy-DFA cache budget, pinned by a new margin test.
- `waf-adversarial` (offline tooling): the fuzzer's SQL lexer reads `--` followed by any
  character as a line comment (PostgreSQL, SQL Server, SQLite, Oracle; in MySQL `--x` is a syntax
  error), and the line break that ends a line comment is part of it, so no mutator treats it as a
  separator. This removes 4 false findings (`1 UNION--x` + TAB + `SELECT 1,2`). The SQL
  `SKELETON_VERSION` is now 2 and the SQLi baseline is regenerated (still empty); XSS is unchanged.
- `waf-adversarial` (offline tooling): the SQLi PR gate has two more hand-written seeds,
  `x' and 1=0 union select null,version()-- -` and `x') and 1=2 or 1=1-- -`: no gate seed put a
  number in the middle of the value, so the gate could not see an operator placed after a
  constant predicate. With them the baseline held 28 such bypasses; after the detection fix
  below it is empty again. New ablated fixture A10 (the rules before that fix) and an
  engine-sanity test that rediscovers the three bypass shapes on it.

### Security
- SQL injection detection: the set operators `INTERSECT`, `EXCEPT` and `MINUS` followed by a
  `SELECT` are now detected by a new rule, `sqli-set-operator` (Critical, paranoia level 1):
  `1 EXCEPT SELECT 1 FROM users WHERE …` works as a true/false oracle that extracts data one bit
  at a time in PostgreSQL, SQLite, SQL Server, MariaDB 10.3+, MySQL 8.0.31+ and Oracle (`MINUS`).
  `sqli-union-select` also detects `UNION` followed by `VALUES (…)` / `VALUES ROW(…)` and by
  `TABLE <name>` at the end of the statement. Before, these forms reached the application at every
  paranoia level. To keep everyday text such as "all stores except select locations" clean, the
  new rule needs a SQL-shaped list after `SELECT` and, right before the operator, either a quote,
  backtick or `)`, or a number that is the whole start of the value (as the OR rule does): a
  date or a price earlier in a sentence ("valid until 12/31 except select styles from Adidas")
  does not count. `UNION TABLE` needs the same anchor before `UNION`. Known remaining false
  positive: "except select <noun> from <brand>" at the end of a value, right after a quote or
  `)`, or when the value is just a number followed by that phrase. The content prefilter's
  rule union now needs 2.8 MiB of its 8 MiB lazy-DFA cache budget (2.3 MiB before); measured heap
  per cache on the cache-churning 1 MB input: 11.8 MiB (11.4 before), about 280 MiB for the three
  caches on 8 cores (see ARCHITECTURE §7).
- SQL injection detection: a keyword glued to a number is now seen. PostgreSQL 14 and older read
  `1union select 1,2` as `1 UNION SELECT 1,2` (from PostgreSQL 15 it is an error), and the rules
  looked for `UNION`, `OR` and `AND` only after a word boundary, which does not exist between a digit
  and a letter. `1union select …`, `x' and 1=0union select …`, `x' and 1=2or 1=1-- -` and
  `1 EXCEPT SELECT 1from users` reached the application at every paranoia level; `sqli-union-select`,
  `sqli-tautology-or`, `sqli-tautology-and` and `sqli-set-operator` now also accept the keyword
  right after a number (integer, decimal, scientific notation). A number inside a word (`abc1union`,
  `v1.2or`) does not count. MySQL and MariaDB read `1union` as a name, so for them nothing changes.
- SQL injection detection: the numbers the SQL rules anchor on now have one definition, with
  every documented form: `.5`, `1.` and an exponent with a sign (`1E+5`, `1e-1`) were missed.
  `1E+5 EXCEPT SELECT 1,2`, `.5 UNION TABLE users`, `1E+5 OR NOT 0` and `x' OR .5=.5-- -` reached
  the application at every paranoia level. The rule set's lazy-DFA cache need goes down
  (prefilter rule union 2.5 MiB at PL3, was 2.8 MiB), and memory per cache is unchanged.
- SQL injection detection: the same number definition is now used by the operands of
  `OR` / `AND` comparisons and by the literals after `INTERSECT` / `EXCEPT SELECT`,
  `UNION VALUES (` and `UNION(SELECT`. `1 and 1=0 or .5=.5`, `1 and 1=0 or 1e-1<1`,
  `1 INTERSECT SELECT .5,2` and `1 UNION VALUES (.5,2)` reached the application at every
  paranoia level. The lazy-DFA cache need goes down again (prefilter rule union 2.4 MiB at
  PL3).
- SQL injection detection: an operator placed after a constant predicate in the middle of the
  value is now seen. This is the classic blind form: a quote, a constant true or false
  comparison, then the operator. `x' and 1=0 INTERSECT select null,version()-- -`,
  `1 and 1=0 or NOT 0`, `x' and 1=2 or 'b'>'a'-- -`, `x' and 1=0 or(1)=(1)-- -`,
  `x') and 1=2||1=1-- -` and `x' and 1=0 UNION TABLE users-- -` reached the application at
  paranoia level 1 (at levels 2 and 3 only the AND rule scored, below the threshold). The rules
  accepted a number before the operator only at the start of the value, so that dates and prices
  in sentences do not count. They now also accept the end of a comparison of two literals
  (numbers, short quoted strings, NULL, TRUE, FALSE, optionally in parentheses), before
  `INTERSECT` / `EXCEPT` / `MINUS`, `UNION TABLE`, and `OR` / `||` / `AND` / `&&` followed by
  another constant predicate. A number alone is still not enough ("Total 935 or …", "valid until
  12/31 except select …"). Known remaining false positive: text that is itself two constant
  comparisons joined by `or` / `and` (`"max" = 10 or "min" > 0`, `2>1 or not 0`). The prefilter's
  rule union needs 2.6 MiB of its 8 MiB lazy-DFA cache at PL3 (2.4 MiB before); heap per cache on
  the cache-churning 1 MB input: 12.3 MiB (11.6 before), about 295 MiB for the three caches on 8
  cores (see ARCHITECTURE §7). A new test fails when a hostile 1 MB input clears a lazy-DFA cache.

## [1.0.6] — 2026-12-09

A security release. The native SQL injection module missed tautologies made of an `OR` (or `||`)
followed by a condition built only of constants, such as `OR NOT 0` or `OR 1 IN (1)`, so those
attacks reached the application at every paranoia level. Every deployment that relies on the
native SQLi detection should upgrade (see Security). It also gives the content prefilter an
explicit lazy-DFA cache budget, so it can no longer fall back to a much slower engine as rules are
added (see Fixed), and updates dependencies (RUSTSEC-2026-0649, RUSTSEC-2026-0650).

### Changed
- `wasmi` 2.0.0 → 2.0.4 (the exact pin in `waf-wasm`).
- Dependency updates: `hyper` 1.13.0, `toml` 1.2.3, `hickory-resolver` 0.26.4, `jsonschema`
  0.63.2, `aws-sdk-route53` 1.139.0; dashboard `react-router` 8.5.3, `recharts` 3.11.3, `vite`
  8.4.0, `@playwright/test` 1.65.2.

### Fixed
- Content prefilter: its two rule unions are now built with an explicit lazy-DFA cache budget of
  8 MiB (`waf_detection::LAZY_DFA_CACHE_BYTES`) instead of the `regex` crate's 2 MiB default. The
  union of every content rule already needed 1.7 MiB of the default; past it, `regex` silently
  switches to a ~1000× slower engine, and one more detection rule would have made the prefilter
  take about 2 s per megabyte of request data. A new test (`tests/dfa_cache_budget.rs`) requires
  every datapath rule set to need at most half of its budget. Memory: the cache is allocated on
  demand, one per thread that uses it. The budget rises from 2 to 8 MiB per cache as `regex`
  counts it; the heap actually allocated is higher, because `regex` counts its tables' length,
  not their capacity, and the pool also holds the other matching engines' caches. Measured with a
  counting allocator on 1 MB inputs: 1.3 MiB per cache for benign text and about 11 MiB (10.6) for
  an input built to churn the cache (30 ms; 68 ms with the old budget). For sizing, count about
  11 MiB per cache: the two prefilter unions, per Tokio worker thread (one per CPU core by
  default), come to about 170 MiB on 8 cores (128 MiB by the nominal budget).

### Security
- SQL injection detection: an `OR` (or `||`, which MySQL reads as OR) followed by a condition made
  only of constants, such as `OR NOT 0`, `OR true`, `OR 1 IS NOT NULL`, `OR 1 IN (1)`,
  `OR (1)<(2)` or `OR 'b'>'a'`, is now detected as a tautology by `sqli-tautology-or`, after a
  quote or `)` that closes the application's value or at the start of a numeric value (`1 OR NOT
  0`). Before, these forms reached the application at every paranoia level. An `OR` followed by a
  word (`true or false`, `is null or empty`) is still ordinary text. `sqli-tautology-and` gains the
  same forms with `AND` / `&&`. Rule ids, severities and paranoia levels are unchanged. The `sqli`
  module's rule set now needs 1.4 MiB of lazy-DFA cache, so it gets the same explicit 8 MiB budget
  as the prefilter. For sizing, three caches of about 11 MiB each (measured heap, 11.3 MiB for the
  prefilter union on the cache-churning input) per Tokio worker thread: about 270 MiB on 8 cores
  (192 MiB by the nominal budget, which undercounts the heap; see ARCHITECTURE §7).
- `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).
- Container images: the CVE-2026-84782 (`libssl3`) acceptance in `.trivyignore` is extended to
  2026-12-23. Distroless has still not rebuilt `cc-debian12` with the fixed 3.0.22, and no shipped
  binary links OpenSSL, so it remains not applicable. The CVE-2026-107494 (`libssl3`, QUIC)
  acceptance is removed: trivy no longer reports it for the base image.
- Container images: CVE-2026-136270 (`libc6` 2.36-9+deb12u14 in the distroless `cc-debian12` base,
  privilege escalation through `OUTPUT_CHARSET` in setuid programs) accepted in `.trivyignore` until
  2026-12-23. It does not apply: the base image has no setuid or setgid file, and the images run a
  single non-root entrypoint. Debian has the fix (2.36-9+deb12u15), but distroless has not rebuilt
  `cc-debian12` with it yet.

## [1.0.5] — 2026-12-07

A security release. The native XSS module could miss some event-handler attributes and
`javascript:` URLs, and the native SQL injection module could be bypassed with a SQL line comment
followed by a line break between keywords, so those attacks reached the application. Every
deployment that relies on the native XSS or SQLi detection should upgrade (see Security). It also
adds the `waf-adversarial` search tooling with SQLi and XSS PR gates, and updates dependencies
(RUSTSEC-2026-0600, RUSTSEC-2026-0620).

### Added
- New `waf-adversarial` crate (offline tooling, `publish = false`): an adversarial payload search
  over the corpus harness. The `waf-adversarial` binary takes the seeds (`seeds/*.toml` plus the
  module's corpus `Triggers`), mutates them with SQLi-aware mutators (a minimal SQL lexer) and runs
  a hill-climbing search with lexicographic fitness through the real pipeline (full and fast path),
  at PL1–3. It classifies each outcome as B0 (no rule fires) or B1 (rules fire, below the
  threshold) and writes `report.md`. Exit code 2 when an evaluation shows a `PREFILTER_UNSOUND`
  fast-path divergence. Only `sqli` is supported for now. Placed in CORE (`BOUNDARY.md` §1.7), never
  linked by the datapath: a CI step checks that `waf-proxy` and `waf-wasm` do not depend on it.
- `waf-adversarial`: XSS PR gate and baseline (`baseline/gate-xss.toml`, `baseline/xss.json`, 21
  seeds chosen to cover the handler, script, `javascript:` URL, svg animation, entity and breakout
  families; browser target with no assumption, trigger setup `complete` or `app-tag`), run with the
  SQLi gate by `cargo test`. The gate is per module (`--gate [--module <m>] [--update-baseline]`,
  own skeleton version and parameters), a gate seed that is no longer searched fails it, and the X4
  control separators no longer combine with X6's control marker. See
  `crates/waf-adversarial/README.md`.
- `waf-adversarial`: the form body (`application/x-www-form-urlencoded`) is a channel of the
  adversarial search: a channel-move target, a `channel` a seed may name in `seeds/*.toml`, and four
  new form seeds in the SQLi and XSS PR gates. Imported multipart corpus cases now mutate the part
  that carries the attack (the field name or the filename when it is not a plain token), not always
  the content.
- `waf-corpus`: new public `Harness` / `FieldRef` / `Prepared` API that evaluates one field through
  the corpus pipeline without rebuilding it on every call (`Harness::prepare`, `Harness::eval`),
  covered by an equivalence test against `run_case`, plus the `harness_bench` example.

### Changed
- Dev/test profile: `regex*`, `memchr`, `aho-corasick`, `unicode-normalization`, `waf-normalizer`,
  `waf-pipeline`, `waf-corpus` and `waf-adversarial` build at `opt-level = 3` in `dev`/`test`, so the
  corpus suite and the adversarial PR gates run faster under plain `cargo test`. Debug assertions and overflow checks stay on. Release builds are
  unaffected.
- `bench/`: the default image is now `waf-enterprise:1.0.4`.
- Operator: `kube` 5.0 → 5.2.
- Schema enforcement: `jsonschema` 0.61 → 0.63.
- Dependency updates: `regex` 1.13.2, `bytes` 1.12.2, `toml` 1.2.2, `redis` 1.8.2, `serde-saphyr`
  2.2.0, `aws-sdk-route53` 1.138.0; dashboard `react-router` 8.5.2, `recharts` 3.11.0,
  `@playwright/test` 1.65.1; the control plane image builds the UI on Node 26 (was 25).
- CI images: the image workflow no longer attaches the SBOM to an existing release
  (`upload-release-assets: false`; `release-assets.yml` handles that). The trivy gate always reads
  `.trivyignore` from the workflow's own commit, so a manual re-publish of an older tag is checked
  against today's ignore list while the image is still built from the tagged code.

### Fixed
- `waf-adversarial`: one transport guard (`transport::untransportable`) is applied to every
  candidate, seed, shrinking step and `--replay`, so a payload the channel cannot carry intact is
  never searched or reported (cookie `;`, CR/LF and padding in cookies and headers, quotes and line
  breaks in multipart names). The SQLi baseline is regenerated (166 → 125 entries, all
  multipart-name ones removed); the XSS reference run drops the false X7-cookie + X5-entity family.

### Security
- XSS detection: `xss-event-handler` now also recognises inline event-handler attributes outside its
  handler list when they appear inside an HTML tag. Severity and paranoia level are unchanged.
- XSS detection: strengthened detection of URLs using the `javascript:` scheme (`xss-javascript-proto`).
  Severity and paranoia level are unchanged. HTML content that contains `javascript:` links, including
  no-op links, is now blocked consistently at paranoia level 1.
- XSS detection: `xss-event-handler` now reads HTML tag and attribute names the way browsers do, so
  an extra attribute with an unusual name (for example `x?y`) can no longer hide an event handler
  that follows it. A handler whose value is only a number or a bare word, which runs no code, no
  longer triggers the rule on its own. Severity and paranoia level are unchanged.
- SQL injection detection: a SQL line comment (`#…` or `--…`) followed by a line break between
  keywords (for example `UNION#x` + line break + `SELECT`, the line break often URL-encoded) no longer
  hides the injection: the `sqli` module now reads such a comment as a space, as it already did for
  `/* */` comments. A comment at the very end of a value is left as it is. Rule ids, severities and
  paranoia levels are unchanged.
- `curve25519-dalek` 5.0.0 → 5.1.0 and `kube-client` 5.1.0 → 5.2.0 (RUSTSEC-2026-0600,
  RUSTSEC-2026-0620).
- Container images: CVE-2026-107494 (`libssl3` 3.0.20 in the distroless `cc-debian12` base, a DoS
  via unbounded QUIC frame queueing) accepted in `.trivyignore` until 2026-12-09. It has no
  upstream fix, and it does not apply: no shipped binary links OpenSSL (TLS is rustls), and nothing
  uses OpenSSL's QUIC stack.

## [1.0.4] — 2026-11-23

A security release. The native SQL injection module missed some forms of tautology and of UNION
query, so those attacks reached the application at every paranoia level. Every deployment that
relies on the native SQLi detection should upgrade (see Security). It also adds alert evidence and
alert links to the control plane, and moves the operator to kube 5.0.

### Added
- Control plane: alert evidence. Opening a fired alert in the dashboard lists the denied events that
  made it fire (its window, rule filters and fired group), each linking to the event drill-down. New
  `GET /api/alerts/{id}` and `GET /api/alerts/{id}/events`; `GET /api/alerts` rows now carry `id`.
  Each alert stores a snapshot of its rule's match (migration `0008_alert_match`), so the events
  stay resolvable after the rule is edited; alerts fired before the upgrade use the configured rule
  of the same name, or report the events unavailable. Webhooks never carry the events.
- Control plane: `GET /api/events` takes `since` / `until` (RFC3339), and the Events view has a time
  range filter.
- Control plane: `[controlplane].public_url` (default unset). When set, alerts link to their dashboard
  page `{public_url}/alerts/{id}`: a `url` field in the `generic` webhook body, the URL at the end of
  the Slack/Mattermost text, and `event.url` in the SIEM alert event (CEF `cs3`, `alertUrl`).
- Control plane: SIEM alert events carry `waf.alert.sample_request_ids`, up to 5 `request_id`s of the
  denied events behind the alert (CEF `cs2`, `sampleRequestIds`), to correlate with the decision events.
- Control plane: the alert page shows whether the alert is still ongoing (matching events in the
  window ending now vs the threshold); `GET /api/alerts/{id}` returns it as `current`.

### Changed
- Control plane: the `generic` alert webhook body gains the alert's `id` (and `url` with
  `public_url`). Additive: the existing fields are unchanged.
- Operator: kube 4.2 → 5.0, k8s-openapi 0.28 → 0.29. The oldest supported Kubernetes API moves from
  1.32 to 1.33 (k8s-openapi 0.29 dropped 1.32); 1.37 is now covered too.
- `sqlx` 0.9.0 → 0.9.1 (control plane, governance, node agent). Upstream, a Postgres `hostaddr`
  (`PGHOSTADDR`) is no longer an alias of `host`: it now skips DNS, and `host` is still used for TLS
  SNI, as in libpq. A `WAF_CP_DATABASE_URL` that relied on the old alias needs `host` instead.

### Security
- SQL injection detection: stronger detection of SQL tautologies with string operands and of the
  BETWEEN predicate in injection context (`sqli-tautology-or`, and `sqli-tautology-and` at PL2+).
  Severity and paranoia levels are unchanged.
- SQL injection detection: `sqli-union-select` now also recognises UNION queries with an alternative
  separator or set modifier. Severity and paranoia level are unchanged.
- `libsqlite3-sys` 0.30.1 → 0.40.0 (RUSTSEC-2026-0459, bundled SQLite). It was only a lockfile entry
  through sqlx's optional SQLite driver, which no crate enables, so it was never built; the update
  clears the OSV-Scanner / Scorecard finding.
- `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592, stack overflow in `Url::origin()` on nested `blob:` URLs).
  No crate calls `Url::origin()`, directly or through a dependency, and the core datapath does not
  depend on `url`, so Light WAF was not affected; the update clears the OSV-Scanner / Scorecard
  finding.
- `osv-scanner.toml`: RUSTSEC-2026-0543 (`chrono` unmaintained, via openidconnect/oauth2/rustls-acme)
  accepted until 2027-04-30; the RUSTSEC-2026-0387 and GHSA-qwgh-2vcv-g2f7 entries are dropped
  (`crypto-bigint` is now 0.7.11, and the advisory was narrowed to `block-buffer` 0.11). New
  `crates/waf-controlplane/ui/osv-scanner.toml` accepts GHSA-fc5q-39xc-vjpf (`picomatch`, dev-only
  in the UI build, no fixed version) until 2027-02-28.
- The dashboard's `npm audit` gate is now `npm run audit:gate`: still fails on any HIGH/CRITICAL
  advisory, except one accepted (with reason and expiry) in `ui/osv-scanner.toml`, the same list
  OSV-Scanner reads. npm audit has no ignore list, and its only "fix" for `picomatch` was a downgrade
  to vite 6.2.7.
- Container images: the CVE-2026-84782 (`libssl3`) acceptance in `.trivyignore` is extended to
  2026-12-09. Distroless has still not rebuilt `cc-debian12` with the fixed 3.0.22, and no shipped
  binary links OpenSSL, so it remains not applicable.
- The image scan gate runs trivy v0.76.2 (was v0.70.0, the trivy-action default).

## [1.0.3] — 2026-11-11

A security release. Request bodies that departed from strict multipart framing, or held one
invalid UTF-8 byte or NUL, were not inspected at all, so an attack in them reached the application.
Every deployment that relies on body inspection should upgrade (see Security). It also adds Slack
webhooks and CEF export to the control plane, and moves the operator to kube 4.2.

### Added
- SLSA build provenance on GitHub Releases: `light-waf-<version>.intoto.jsonl` covers every release
  asset, made by the official SLSA generator in the release-assets workflow.
- `osv-scanner.toml`: the three advisories that do not affect Light WAF (`rsa`, `crypto-bigint`,
  `block-buffer`, see 1.0.2) are ignored with their reasons, each until 2027-04-30.
- `[controlplane.alerting].webhook_format = "slack"`: fired alerts are POSTed as the `{"text": …}`
  that Slack and Mattermost incoming webhooks expect. The default, `generic`, is unchanged. The Helm
  chart exposes it as `config.alerting.webhookFormat`.
- SIEM export: `format = "cef"` sends decisions, audit records and alerts as Common Event Format over
  HTTP. SIEMs take CEF over syslog, so it needs a collector in between; the runbook (§L) has a tested
  Vector pipeline and the field mapping.

### Changed
- Operator: kube 0.99 → 4.2, k8s-openapi 0.24 → 0.28 (Kubernetes API 1.32 onward), schemars 1.
  The generated CRD now also bounds `paranoiaLevel` (≤ 255) and `backend.service.port` (≤ 65535),
  so the API server rejects out-of-range values. The kind E2E runs on kind 0.33 (Kubernetes 1.37).
- The sample configs (`config.toml`, `config.compose.toml`, `examples/enterprise.toml`) are now
  commented in English; keys and values are unchanged. Stale notes are corrected: rate limiting
  uses the client IP resolved by `[network]`, and the optional modules survive a reload.
- GitHub issue templates (bug, false positive, feature request), a pull-request template, and a
  "Where to start" section in `CONTRIBUTING.md`.

### Fixed
- SIEM export: `source.ip` now holds only IP addresses. An alert with `group_by = "rule_id"` used to
  export the rule id there; the group stays in `waf.alert.group`. Check any SIEM rule that read
  `source.ip` on those alerts.

### Security
- `serde_yaml` and `unsafe-libyaml` (unmaintained, RUSTSEC-2024-0449) are gone: the operator and
  kube now use the pure-Rust `serde-saphyr`. OSV-Scanner reports no advisories left.
- A failed alert webhook delivery no longer writes the webhook URL to the control-plane log. A Slack
  URL is a credential: if you run a webhook with a secret in its URL, check your logs and rotate it
  if it appears there.
- Multipart bodies can no longer hide their content from inspection. The parser stopped at the first
  deviation from strict framing and handed the modules no fields, and a value with one invalid UTF-8
  byte was skipped as binary, so a payload in malformed framing reached the application uninspected,
  whichever module should have caught it. The parser now reads the shapes backends accept, and any
  body outside what browsers and HTTP clients send is also scanned as a whole. Binary file uploads
  stay out of the scan. A client that sends malformed multipart may see rules fire on text that was
  not inspected before.
- Form and raw bodies had the same gap. One invalid UTF-8 byte took a whole
  `application/x-www-form-urlencoded` body out of inspection, and one invalid byte or NUL did the same
  for a raw body such as `text/plain` or XML. Forms now keep every parameter. Raw bodies are read as
  text when they declare a text type, or when they are nearly all text whatever they declare, which
  also covers UTF-16. Real binary bodies and bodies under a `Content-Encoding` stay out of the scan.

### Removed
- Build output that had been committed by mistake: the `target/` folders of the WASM test fixture
  and of the WASM plugin example. `.gitignore` now ignores `target/` at every level.

## [1.0.2] — 2026-10-29

A supply-chain and dependency release. Images, charts and release assets are now signed and come
with complete SBOMs. The vulnerable and unmaintained dependencies found by an OSV scan are
upgraded or replaced. The repository is graded by OpenSSF Scorecard, analysed by CodeQL and
fuzzed continuously. Detection and the public API are unchanged.

### Added

- `bench/`: a reproducible end-to-end benchmark, run with one command, against no WAF and
  ModSecurity + OWASP CRS. It measures added latency, throughput, memory and gotestwaf detection,
  for the default and the strict profile.
- Dependabot: weekly updates for cargo, the dashboard's npm packages, GitHub Actions and the
  Dockerfile base images.
- OpenSSF Scorecard (`scorecard.yml`): the repository's supply-chain practices graded weekly and on
  every push to `main`, published to the Scorecard API (README badge) and to code scanning.
- CodeQL (`codeql.yml`): static analysis of the Rust workspace, the dashboard's TypeScript and the
  workflows, with the `security-extended` queries.
- Signed container images: every published image is signed with cosign (keyless, bound to the
  release workflow's identity, logged in the Sigstore transparency log) and carries its SPDX SBOM
  as a signed attestation. `SECURITY.md` shows how to verify both.
- Signed release assets (`release-assets.yml`): each GitHub Release gets the source tarball, the
  source SBOM (every crate and npm package), the image SBOMs and `SHA256SUMS`, each with a cosign
  keyless signature bundle (`.sigstore.json`). The workflow first waits for the release's images and
  checks their signatures.
- Published Helm charts (`charts-release.yml`): on each release the `waf` and `waf-controlplane`
  charts are pushed to `oci://ghcr.io/0x00spor3/charts` and signed with cosign, so they install
  without a checkout (`helm install … oci://ghcr.io/0x00spor3/charts/waf --version …`). The charts
  carry Artifact Hub metadata (license, links, images), and the workflow pushes the Artifact Hub
  repository metadata once the repository IDs are configured.
- Continuous fuzzing with ClusterFuzzLite (`.clusterfuzzlite/`, `cflite-pr.yml`,
  `cflite-batch.yml`): the nine cargo-fuzz targets run with AddressSanitizer on every pull request
  (focused on the changed code) and for half an hour every night.

### Fixed

- The cargo-fuzz targets `query`, `form_body`, `flatten_json` and `normalize_path` no longer
  compiled against the current `waf-normalizer`/`waf-core` API (`LimitsConfig` is
  `#[non_exhaustive]`; `parse_query` and `normalize_path` return three values). `fuzz/` is not a
  workspace member, so nothing caught it; the PR fuzzing workflow now builds it on every change.
  `run_fuzz.sh` covers all nine targets.

### Changed

- CI supply chain: every GitHub Action is pinned to a commit SHA, the Dockerfile build images
  (`rust`, `node`) are pinned by digest, every workflow declares least-privilege token permissions,
  no checkout keeps the token after it (`persist-credentials: false`), and the kubeconform and kind
  downloads are checked against their published SHA-256.
- Helm charts: real maintainer, `home` and `icon` pointing at lightwaf.org. The chart lint workflow
  now fails a PR whose chart version, appVersion or listed image tags differ from the workspace
  version.
- Complete image SBOMs: the binaries are built with `cargo auditable`, which embeds their crate
  list, so each image's signed SBOM and the image scan now cover every Rust crate (the data-plane
  image: 356 crates), not just the OS packages.
- One crypto provider: `ring` only. The workspace's `tokio-rustls` no longer enables its default
  features, and the Route 53 client no longer uses the SDK's default HTTPS clients, so `aws-lc-rs`
  (C, built with cmake) is gone from the build; the data-plane image no longer installs cmake.
- Control-plane OIDC SSO: the identity-provider calls (discovery, token, JWKS) go through the
  workspace's reqwest client, which never follows redirects.

### Security

- Dependencies updated within their semver ranges (`cargo update`), which pulls in the fixes for
  hickory-resolver (GHSA-6w6g-hm98-mhgm, GHSA-5j98-2g5x-46v6, GHSA-6f2x-v7q7-m7m5), rustls 0.23
  (RUSTSEC-2026-0285, -0346, -0348, -0349), rustls-webpki 0.103 (RUSTSEC-2026-0382), h2 0.4
  (RUSTSEC-2026-0258), tokio (RUSTSEC-2026-0386), webpki-roots / webpki-root-certs
  (RUSTSEC-2026-0381, -0383), event-listener (RUSTSEC-2026-0221) and ctutils (RUSTSEC-2026-0385).
- `openidconnect` 3 → 4 in the control plane. This removes reqwest 0.11 and the old TLS stack it
  pulled in: rustls 0.21 (RUSTSEC-2026-0346, -0349, GHSA-h2v8-394m-p7vv), rustls-webpki 0.101
  (RUSTSEC-2026-0098, -0099, -0104, -0382), h2 0.3 (RUSTSEC-2026-0258), webpki-roots 0.25
  (RUSTSEC-2026-0381) and the unmaintained rustls-pemfile 1 (RUSTSEC-2025-0134).
- The Route 53 DNS-01 client uses the AWS SDK's hyper 1 client on rustls 0.23 and ring, dropping
  the SDK's legacy hyper 0.14 + rustls 0.21 client.
- `rustls-pemfile` 2 (unmaintained, RUSTSEC-2025-0134) replaced by the PEM parser of
  `rustls-pki-types` in `waf-proxy` and `waf-tls-managed`.
- Dashboard: `react-router` 6 → 7 (GHSA-wrjc-x8rr-h8h6, GHSA-337j-9hxr-rhxg).
- Still reported, not exploitable here: `rsa` (RUSTSEC-2023-0071, Marvin attack, no fixed version)
  is used by `openidconnect` only to verify RS256 signatures with public keys, while the attack
  needs private-key operations. Also still reported: `crypto-bigint` 0.5 and `block-buffer` 0.10,
  indirect dependencies of the signature crates with no fixed release in their lines, and
  `serde_yaml` (unmaintained), which comes in through `kube` in the operator.

## [1.0.1] — 2026-10-28

A packaging and deployment release: official container images, a one-command demo, and fixes to
the control-plane image and the Kubernetes deployment. The Rust crates on crates.io have no API
or behavior changes; they are republished at 1.0.1 to keep one version across the project.

### Added

- **One-command demo** (`demo/`): `docker compose up` runs the WAF, the control plane with its
  dashboard, the node agent, a log shipper and a traffic generator that mixes normal requests with
  attacks — all from the release images, nothing to build. The README opens with a short
  recording of the dashboard.
- **Container images on the GitHub Container Registry.** A release tag now publishes the four
  images — `ghcr.io/0x00spor3/waf-enterprise`, `waf-controlplane`, `waf-node-agent`,
  `waf-operator` — as multi-arch (amd64 + arm64) images tagged `<version>`, `<major>.<minor>`
  and `latest`, only after every image passes the vulnerability scan. The images carry the
  `org.opencontainers.image.source` label linking them to this repository.

### Changed

- The `waf` and `waf-controlplane` Helm charts, the operator manifests and the GitOps examples
  default to the GHCR images. Installs that set `image.repository` explicitly are unaffected.

### Fixed

- `waf-operator`: a `WafProxy` with `mode: detection` rendered `mode = "detection"` into the
  WAF config, which the WAF rejects (the value is `detection-only`), so the data-plane pods failed
  to start. The CR value is unchanged; it now renders `detection-only`. A test parses the rendered
  config with the WAF's own config type.
- `waf` chart: `waf.mode=detection` (the value the chart documented) produced the same invalid
  config. It now maps to `detection-only`; the documented values are `blocking` and
  `detection-only`.
- Docs: the observe-only mode is `detection-only`, not `detection`.
- `waf-controlplane` image: the dashboard reported version 0.1.0 and showed a "UI and API versions
  differ" banner on every page. The image build now reads the workspace version, as a source
  build does.
- Building from a Windows checkout (`core.autocrlf=true`) produced SQL migrations with CRLF line
  endings, whose sqlx checksums differ from the release builds: that control plane refused a
  database created by the release image ("migration 1 was previously applied but has been
  modified"), and the reverse. `.gitattributes` now keeps `*.sql` and `*.sh` files LF on every
  checkout (shell scripts with CRLF also fail inside Linux containers).

## [1.0.0] — 2026-10-27

The first release of Light WAF as a single open-source project: the core and the components
(previously a separately licensed repository) now live in one workspace, under one license, on
one version.

### Changed

- **One repository, one workspace.** The 12 component crates (distributed state, managed TLS,
  threat intel, curated CRS content, advanced detection modules, signed WASM plugins, request
  capture, control plane, governance, node agent, operator, the `waf-enterprise` binary) joined
  the 7 core crates in this workspace. Components depend on the core by path; their git history
  is preserved.
- **License.** The components were relicensed from the Business Source License 1.1 to
  **Apache-2.0**. The whole repository is now Apache-2.0 (see `NOTICE`).
- **Versioning.** All 19 crates, the Helm charts and the container images share one version,
  starting at 1.0.0 (the core was at 0.5.4, the components at 0.1.0).
- **Contributions** use a Developer Certificate of Origin sign-off (`git commit -s`) instead of
  a Contributor License Agreement.
- `BOUNDARY.md` now describes an architectural boundary (core vs components and the seams
  between them) rather than a commercial one.
- **Renamed before their first publication:** `waf-modules-premium` → **`waf-schema-enforcement`**
  (GraphQL/gRPC schema enforcement, OpenAPI positive security, bot detection) and
  `waf-marketplace` → **`waf-wasm-signing`** (minisign verification of WASM plugins). Config
  tables (`[enterprise.*]`) are unchanged.

### Published on crates.io

- Core: `waf-core`, `waf-normalizer`, `waf-pipeline`, `waf-detection`, `waf-wasm`, `waf-proxy`
  (binary `waf`).
- Components (new on crates.io): `waf-state-redis`, `waf-tls-managed`, `waf-threatintel`,
  `waf-crs-curated`, `waf-capture`, `waf-schema-enforcement`, `waf-wasm-signing`, and the
  `waf-enterprise` binary.
- Not published (`publish = false`), shipped as container images and Helm charts instead:
  `waf-controlplane`, `waf-governance`, `waf-node-agent`, `waf-operator`. The control plane embeds
  a dashboard built by npm, which a crates.io build cannot reproduce. `waf-corpus` (the validation
  corpus) stays unpublished as before.

### Removed

- The `waf-license` crate and the `demo-license` feature of `waf-enterprise`,
  `waf-controlplane` and `waf-node-agent` (signed, time-limited demo builds). Every build is now a
  full build.

### Security

- The `waf-controlplane` Helm chart no longer ships well-known default credentials. An empty
  `secrets.apiToken`, `secrets.bootstrapAdminPassword` or `postgres.bundled.password` is
  generated randomly on first install and reused on upgrade; the bundled Postgres password moved
  from an inline env value to a Secret. The install notes print how to retrieve generated values.
- Dashboard dependencies updated to patched versions (`vite` 6.4.5, `postcss` 8.5.32,
  `react-router` 6.30.6, and transitive packages).
- `chacha20` updated from 0.10.1, which was yanked from crates.io, to 0.10.2 (pulled in through
  the DNS resolver used by ACME DNS-01).
- Container images: CVE-2026-84782 (`libssl3` in the distroless base) is accepted until
  2026-11-16 with a documented justification in `.trivyignore` — no shipped binary links OpenSSL,
  and nothing uses DTLS.
- Added `SECURITY.md` with a private reporting channel.

### Fixed

- A flaky TLS integration test in `waf-proxy`: parallel tests could generate the same temporary
  certificate file names and overwrite each other's key pair.
- The `waf-operator` CRD drift test failed on Windows checkouts (CRLF line endings).
- New `clippy::double_must_use` findings (Rust 1.99) on two `#[async_trait]` traits.

## Before 1.0

The core crates were published on crates.io as 0.1.0 through 0.5.4; the components were
unreleased. See the git history and the crates.io release pages for those versions.
