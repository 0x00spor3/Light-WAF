<!-- SPDX-FileCopyrightText: 2026 0x00spor3
     SPDX-License-Identifier: Apache-2.0 -->

# 3. WAF configuration

The proxy reads one TOML file (`--config`). This chapter is a reference to that file, grouped by task.
The OPEN sections (`[proxy]`, `[tls]`, `[waf]`, `[rate_limit]`, `[network]`, `[limits]`, `[modules.*]`)
are read by the core; the `[enterprise.*]` sections are read by the enterprise binary. They live in the
same file — the core simply ignores tables it doesn't know.

> Every enterprise section is **default-off**. A file with no `[enterprise.*]` tables (or all disabled)
> behaves exactly like the core `waf-proxy`.

- [Proxy & backend](#proxy--backend)
- [TLS](#tls)
- [Detection & the block threshold](#detection--the-block-threshold)
- [Rate limiting](#rate-limiting)
- [Client-IP resolution](#client-ip-resolution)
- [Request limits](#request-limits)
- [Detection modules](#detection-modules)
- [Managed rules (CRS)](#managed-rules-crs)
- [Resilience](#resilience)
- [Enterprise modules](#enterprise-modules)

## Proxy & backend

```toml
[proxy]
listen  = "0.0.0.0:8080"          # where the WAF accepts client traffic
backend = "http://127.0.0.1:8000" # your origin; the WAF forwards allowed requests here
```

## TLS

TLS termination is **off by default** — the listener serves cleartext (HTTP/1.1 + h2c). When you turn
it on, the listener serves **only** TLS on that port (no cleartext fallback), and an unreadable
certificate at boot is **fatal** (fail-closed, never a silent downgrade).

### Certificate from a file (OPEN)

```toml
[tls]
enabled   = true
cert_path = "/etc/waf/tls/cert.pem"   # PEM chain, leaf first
key_path  = "/etc/waf/tls/key.pem"    # PKCS#8 / PKCS#1 / SEC1
alpn      = ["h2", "http/1.1"]
```

### Managed ACME certificates (enterprise)

`waf-tls-managed` obtains and rotates certificates automatically — **hitless** (no acceptor rebuild on
renewal). When enabled, `cert_path`/`key_path` are ignored; `[tls].enabled` still governs on/off.

```toml
[tls.acme]
enabled   = true
domains   = ["waf.example.com"]      # SANs; dns-01 supports wildcards "*.example.com"
email     = "ops@example.com"
strategy  = "tls-alpn-01"            # "tls-alpn-01" (default) | "dns-01"
cache_dir = "acme-cache"             # persists the account + cert across restarts
staging   = true                     # true = CA staging (avoid Let's Encrypt prod rate limits)
```

- **`tls-alpn-01`** proves control on the same port via the `acme-tls/1` ALPN. Needs a reachable
  public IP on that port.
- **`dns-01`** proves control by publishing a TXT record — works behind NAT and for **wildcards**. It
  needs a provider block and credentials in the environment (never in the file):

  ```toml
  [tls.acme]
  strategy = "dns-01"
  provider = "cloudflare"              # "cloudflare" | "route53"

  [tls.acme.dns]
  zone_id                  = "<zone or hosted-zone id>"
  propagation_timeout_secs = 120       # wait for the TXT to appear on the authoritative NS
  renewal_days             = 60        # renew ahead of the ~90-day LE lifetime
  ```

  | Provider | Environment variables |
  |---|---|
  | `cloudflare` | `CF_API_TOKEN` |
  | `route53` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (+ optional `AWS_SESSION_TOKEN`, `AWS_REGION`) |

  **Clustered DNS-01** (`cluster = true`) coordinates multiple nodes through Redis so exactly one node
  issues for the whole cluster and the others converge. It requires `[enterprise].redis_url` and
  `WAF_CERT_STORE_KEY` (encrypts the private key at rest).

### Mutual TLS (client certificates)

```toml
[tls.mtls]
enabled = true
ca_path = "/etc/waf/clients-ca.pem"   # PEM bundle of trusted client CAs
```

With `enabled = false` there is no client authentication — exactly the OPEN behavior.

## Detection & the block threshold

```toml
[waf]
mode            = "blocking"   # "blocking" (enforce) | "detection-only" (observe only)
block_threshold = 5            # deny when the anomaly score reaches this
paranoia_level  = 1            # 1..=4 — higher activates more (and noisier) rules
```

### Severity scores

This table maps each rule's severity to the points it adds to the score. **This, together with
`block_threshold`, is your main tuning surface** (see [Concepts](01-concepts.md#points-come-from-severity)).

```toml
[waf.severity_scores]
critical = 6   # a single critical (6) blocks on its own at threshold 5
error    = 4
warning  = 3   # two warnings (3+3) also block
notice   = 2   # a lone notice never blocks
```

To make the WAF stricter, lower `block_threshold` or raise severities. To reduce false positives on a
noisy rule class, lower that severity so it only contributes in combination.

## Rate limiting

An L7 token bucket applied at connection time, keyed per client.

```toml
[rate_limit]
enabled        = true
key            = "client_ip"
requests       = 100        # tokens per window
window_seconds = 60
burst          = 100        # bucket capacity (default = requests)
action         = "block"    # "block" → 429 | "score" → add `score` points instead
score          = 5          # points when action = "score"
max_tracked_keys = 100000   # memory cap; idle buckets are swept
```

`[rate_limit]` sets the **policy** (capacity/refill). *Where* the bucket state lives — single-node
memory vs cluster-wide Redis — is decided by [`[enterprise].redis_url`](#cluster-wide-rate-limiting).

## Client-IP resolution

The client IP is derived **once** and reused by rate limiting, logging, and reputation. It is
fail-safe: with `trusted_proxies` empty, the `X-Forwarded-For` header is **always ignored** and the
peer socket address is used — an unconfigured deploy cannot be spoofed.

```toml
[network]
trusted_proxies  = ["10.0.0.0/8", "::1"]   # CIDRs of YOUR proxies/LBs/CDNs
client_ip_header = "X-Forwarded-For"
trusted_hops     = 1                        # hops to trust counting from the RIGHT (never the first IP)
```

> If your WAF sits behind a load balancer or CDN and you do **not** set `trusted_proxies`, every
> request appears to come from the LB's IP — and per-IP rate limiting throttles everyone together. Set
> `trusted_proxies` to your infrastructure's ranges.

## Request limits

Structural caps that reject malformed or oversized requests before content inspection (a `rejected`
verdict).

```toml
[limits]
max_body_size   = 1048576   # 1 MiB
max_header_size = 8192      # per header
max_headers     = 100
max_params      = 100
max_cookies     = 50
max_json_depth  = 20
```

The body is read up to `max_body_size` and no further. A larger one gets a 400 under
`on_parser_limit = "fail_closed"` (the default), or is streamed to the backend uninspected under
`"fail_open"`; it is never held in memory whole. Inspection cost grows with the body: where no
endpoint needs large bodies, a lower `max_body_size` lowers the worst case in proportion.

### Request bodies in flight: the budget and the pace

A body is read whole before it is inspected, so every request with a body holds memory until it is
forwarded. Without a bound across requests, one client holding many unfinished bodies (h2 lets it
open dozens of streams per connection) could make the WAF use `connections x streams x
max_body_size` and get it OOM-killed. These limits are on by default:

```toml
[limits]
# body_budget_bytes          = 268435456 # absent = automatic (below); 0 = no budget
body_budget_per_client_bytes = 0         # 0 = off; see below before enabling
body_budget_wait_ms          = 2000      # longest total wait for room in the budget
body_min_rate_bytes_per_s    = 4096      # 0 = no minimum rate
body_min_rate_grace_ms       = 5000      # before the rate is checked
body_pressure_min_rate_bytes_per_s = 32768 # while a request waits for room; 0 = off
body_idle_timeout_ms         = 30000     # longest silence between two body frames; 0 = none
body_first_byte_timeout_ms   = 2000      # h1: longest wait for a body's first byte; 0 = none
header_read_timeout_ms       = 30000     # h1 request head, and idle keep-alive; 0 = none
h2_max_concurrent_streams    = 100       # per h2 connection
```

- **The budget** bounds the request-body bytes the whole process holds: being read, waiting for an
  inspection thread, being forwarded. A body is charged as its bytes arrive. An HTTP/1 body is
  also charged the next chunk before it is read: 64 KiB, the most one read of a client
  connection hands over (never more than what is left of a declared length), so a request that
  waits for room holds no chunk of its body it has not paid for. An h2 body is charged each frame once it has
  it, with no advance: a stream that sends no data holds nothing.
  - When the budget stays full for `body_budget_wait_ms` (counted over the whole body):
    `mode = "blocking"` answers **503** with `Retry-After: 1` and forwards nothing;
    `mode = "detection-only"` forwards the request **without inspection**, its body streamed
    (what was read, then the rest as it arrives), with a warning. Never a 503 in detection-only.
  - Requests without a body (GET, HEAD) never touch it.
  - **Sizing.** Absent, the budget is a quarter of the container's memory limit, at most 256 MiB,
    read from the cgroup at startup (v2 `memory.max`, v1 `memory.limit_in_bytes`); with no limit
    found (none set, or not Linux) it is 256 MiB. It is never below `max_body_size + 1`. The
    startup log line `request-body budget` gives the value and where it came from, and warns when
    it is above half the container limit. To set it yourself: the memory the container can give
    to bodies in flight, about a quarter of its limit, and room for as many bodies of
    `max_body_size` as you expect large uploads at once (256 MiB = 256 bodies of 1 MiB, but only
    2 of 100 MiB: raise it, and the container limit, with `max_body_size`). The startup log warns
    when the budget holds fewer than 16 bodies of `max_body_size`.
  - A value between 1 and `max_body_size` is refused at load. The size is fixed at startup (a
    reload logs a warning and keeps it), and a reload that raises `max_body_size` to the budget
    or above is refused, the running configuration kept: such bodies could never get room.
- **The pace** frees the budget from clients that stop sending. After `body_min_rate_grace_ms`, a
  body must have arrived at an average of `body_min_rate_bytes_per_s` since it started, and no two
  frames may be more than `body_idle_timeout_ms` apart. The first byte of an HTTP/1 body must come
  within `body_first_byte_timeout_ms` of its head. Time spent waiting for the budget does not
  count. A body too slow gets **408** in blocking mode (nothing forwarded); in detection-only it is
  forwarded uninspected and the rest streamed.
  - It is an average, not a total time: a legitimate upload at the minimum rate always completes,
    whatever `max_body_size` (measured with a 32 KiB/s minimum: a 100 MiB upload at 35.5 KiB/s
    took 48 minutes and passed).
  - The defaults are lenient on purpose: 4 KiB/s (32 kbit/s), 30 s of silence. The trade-off: a
    lower rate makes holding the budget cheaper. Holding it with bodies costs about `budget x rate
    / max_body_size` of upload bandwidth, in proportion to the rate (measured with the minimum
    rate alone: 378 KiB/s of 1 MiB bodies, each held 256 s, kept a 64 MiB budget full). With a
    large `max_body_size` that cost falls: see the per-client share.
  - What remains without a connection limit: request heads that declare a body and send one byte
    of it hold their read credit until the grace period ends, so enough of them, renewed often
    enough (about `budget / 64 KiB / grace` requests per second), keep the budget full (measured,
    64 MiB budget: 1100 connections, 223 requests/s, 22 KiB/s kept it nearly full, and 34 to 39
    of 60 legitimate uploads passed). Heads with no body byte are cut after
    `body_first_byte_timeout_ms` (measured: 500 requests/s from 1100 connections held 63 MiB on
    average, and 60 of 60 uploads passed).
  - **Streaming clients** (a body sent with long pauses, gRPC client streaming): bodies are read
    whole before inspection, so such requests are subject to the pace. Turn the rate off
    (`body_min_rate_bytes_per_s = 0`), and the pressure rate (`body_pressure_min_rate_bytes_per_s
    = 0`), raise `body_idle_timeout_ms` to the longest pause, and keep the budget: it still bounds
    what they hold.
- **The pace under pressure** makes holding the budget expensive without cutting slow links when
  nothing is at stake. While at least one request waits for room in the budget, the body that
  holds budget at the lowest average rate since it started is cut, if that rate is under
  `body_pressure_min_rate_bytes_per_s` and its grace period (`body_min_rate_grace_ms`) is over:
  **408** in blocking mode, the rest streamed uninspected in detection-only (its room is freed
  once what it had read is handed to the backend). One body at a time, as many as the waiting
  requests need. A body read whole (waiting for inspection, being inspected or forwarded) is
  never cut. Metric: `reason="pressure"`; each cut is logged (`request-body budget under
  pressure`, with the rate, then the request's 408 or uninspected warning).
  - **The trade-off.** Without anyone waiting, nothing changes: a legitimate upload slower than
    the pressure rate but above the minimum rate completes (measured: 300 KB at 8, 16, 24 and 40
    KiB/s, all 200). When the budget is full and others wait, such an upload can lose its place
    to them: it is the slowest body, so it is cut first. An HTTP/1 body stays paid 64 KiB ahead of
    what it received, so it needs new room as it reads, and `body_budget_wait_ms` counts over the
    whole body: in a budget kept full, a slow upload gets 503 for no room, whatever its rate
    (measured: 300 KB at 8, 16 and 40 KiB/s during the attack below, the attacker sending
    2010 KiB/s, all 503 within 7 s). This is a known residual, not fixed in this release. A
    higher pressure rate makes the attack dearer and cuts faster links under load; 0 turns it
    off.
  - **What it costs an attacker** (measured, 64 MiB budget, `max_body_size` 1 MiB, 64
    connections each sending a 1 MiB body but its last bytes, then holding it, and reconnecting
    when cut, while legitimate 300 KB uploads came at 2/s for 480 s): with the pressure rate,
    960 of 960 uploads passed (p50 0.19 s), and the attacker had to send 2010 KiB/s to keep the
    budget full, each body cut after 32 s; without it (minimum rate only), 13 of 960 passed and
    378 KiB/s was enough. An attacker that gives each body up after 28 s, before it can be cut,
    and starts another still denies (103 of 960 passed), for 2394 KiB/s. In general about
    `budget x pressure_rate / max_body_size`.
- **The per-client share** (off by default) is the most one client may hold of the budget, the
  client being the IP resolved with `[network]` (an IPv6 client by its /64: one subscriber usually
  has a whole /64). A client over it gets 503 at once (detection-only:
  forwarded uninspected); others are not affected. At least `max_body_size + 1`. **Enable it only
  with `[network] trusted_proxies` set when the WAF is behind a load balancer or CDN**: otherwise
  every client is the load balancer's IP and they all share one share.
- **Memory outside the budget, and container size.** The budget counts body bytes, not the WAF's
  memory. Each connection that sends a body costs more: the WAF's own memory beyond the bytes
  charged (hyper's read buffers, connection state, memory the allocator keeps after refused
  connections; measured: 160 to 190 KiB per connection 25 s into an attack of 32 to 256
  connections, 280 to 320 KiB at the end of the 90 s runs below), and the kernel's socket
  buffers of the connections waiting for room, which the container's memory limit counts too.
  So a container survives only so many such connections. Measured with the automatic budget,
  `max_body_size` 1 MiB, two CPUs, and an attacker whose HTTP/1 connections each send a 1 MiB
  body but its last bytes and hold it, reconnecting when refused or cut, for 90 s; "sustained"
  is the largest number with no OOM kill in 2 runs of 2:

  | Container memory limit | Automatic budget | Connections sustained | OOM-killed | At the sustained number, peak `anon` / `sock` |
  |---|---|---|---|---|
  | 256 MiB | 64 MiB | 208 | 224 | 136-141 MiB / 113-114 MiB |
  | 512 MiB | 128 MiB | 448 | 480 | 254-264 MiB / 256-283 MiB |
  | 1 GiB | 256 MiB | 1088 | 1152 in 1 run of 2, 1280, 1536 in 1 run of 2, 2048 | 577-584 MiB / 448-500 MiB |

  These are what this attacker reached on one host, not a guarantee: a faster attacker fills the
  socket buffers sooner. **Until the WAF has its own connection limit, limit concurrent
  connections on the load balancer in front of it**, per client and in total, well below the row
  of its container size, leaving room for legitimate traffic.
- **Connections.** `header_read_timeout_ms` closes an HTTP/1 connection whose request head is not
  complete in time (slowloris), and a keep-alive connection idle for as long between two requests.
  `h2_max_concurrent_streams` is announced to h2 clients (RFC 9113 recommends at least 100); it is
  fixed at startup. A cleartext connection that sends nothing at all is closed by the same timeout.
  An unfinished TLS handshake and an idle h2 connection are not timed out yet. Each connection also
  takes a file descriptor: see [Open files and connections](08-operations.md#open-files-and-connections).
- Metrics: `waf_body_budget_bytes`, `waf_body_budget_in_use_bytes`,
  `waf_body_rejected_total{reason="budget|client_share|min_rate|idle|first_byte|pressure", action="rejected|skipped"}`;
  the 503s count as `waf_requests_total{decision="overloaded"}`, the 408s as `bad_request`.

## Inspection threads

Inspecting a request costs CPU in proportion to its size: microseconds for an ordinary request, up
to about 0.3 s for a hostile 1 MiB body. Small requests are inspected inline; larger ones on a
bounded set of threads, so that a few expensive bodies cannot delay everything else (health probes
included). On by default; the defaults need no tuning.

```toml
[inspection]
pool_threads     = 0       # large lane: 0 = one thread per CPU
medium_threads   = 0       # medium lane: 0 = half the large lane, at least 1
inline_max_bytes = 4096    # up to this many inspected bytes: inline, no handoff
large_min_bytes  = 65536   # from this size: the large lane; in between: the medium lane
queue_timeout_ms = 2000    # longest wait for a thread
max_queue        = 256     # requests waiting per lane; the next one is refused at once
```

- *Inspected bytes* are path + query + headers + body, as received.
- Two lanes keep a form of a few dozen KB from queuing behind 1 MiB uploads.
- When a lane stays full (the wait expires, or `max_queue` requests already wait):
  - `mode = "blocking"`: **503** with `Retry-After: 1`. The request is never forwarded
    uninspected: that would let anyone switch the WAF off by sending a few large bodies first.
  - `mode = "detection-only"`: the request is forwarded **without inspection**, with the warning
    `inspection skipped` in the log. Never a 503.
- Under such a load, large legitimate uploads wait with the attacker's bodies and can get the 503;
  small and medium requests are not affected.
- Every value is valid. `queue_timeout_ms = 0` or `max_queue = 0`: never wait.
  `inline_max_bytes` at or above `large_min_bytes`: a single lane. A very large
  `inline_max_bytes` inspects everything inline, as earlier releases did — not recommended.
- Thread counts take effect at startup (a reload logs a warning and keeps them); the other values
  follow a reload.
- Metrics: `waf_inspection_queue_depth`, `waf_inspection_in_flight`, `waf_inspection_threads`,
  `waf_inspection_queue_wait_seconds` (all per `lane`), `waf_inspection_rejected_total{lane,
  reason="timeout|queue_full", action="rejected|skipped"}`, `waf_inspection_inline_total`, and
  `waf_requests_total{decision="overloaded"}` for the 503s.

## Detection modules

Native rule modules, each toggled on/off. All are on by default in the sample config. They contribute
to the anomaly score by severity — none blocks unilaterally.

```toml
[modules.sqli]            { enabled = true }   # SQL injection
[modules.xss]             { enabled = true }   # cross-site scripting
[modules.path_traversal]  { enabled = true }
[modules.rce]             { enabled = true }   # remote command execution
[modules.lfi_rfi]         { enabled = true }   # local/remote file inclusion
[modules.ssrf]            { enabled = true }   # server-side request forgery
[modules.ldap]            { enabled = true }   # LDAP injection
[modules.nosql]           { enabled = true }   # NoSQL injection
[modules.mail]            { enabled = true }   # mail-header injection
[modules.ssti]            { enabled = true }   # server-side template injection
[modules.scanner]         { enabled = true }   # scanner/tool fingerprint on User-Agent
[modules.ssi]             { enabled = true }   # server-side includes
[modules.xxe]             { enabled = true }   # XML external entity
[modules.header_injection]{ enabled = true }
[modules.request_smuggling]{ enabled = true }  # HTTP framing validation (structural)
```

(TOML requires each module on its own `[modules.name]` line with `enabled = true`; the compact form
above is just for the overview.)

### Structural protocol protections (opt-in)

GraphQL and gRPC caps guard the **shape** of an operation (depth/aliases/fields/batch), not its
content — like `request_smuggling`. They are endpoint-specific, so they default off and need tuning.

```toml
[modules.graphql]
enabled             = false
paths               = ["/graphql"]
max_depth           = 15
max_aliases         = 30
max_fields          = 1000
max_directives      = 50
max_batch           = 10
block_introspection = false        # true → __schema/__type return 403

[modules.grpc]
enabled           = false
max_message_bytes = 4194304        # 4 MiB
max_fields        = 4096
max_depth         = 16
on_compressed     = "reject"       # opaque compressed payload: "reject" | "passthrough"
```

## Managed rules (CRS)

The CRS engine loads SecRule `.conf` files. This is also the file the [node agent](05-rule-management.md)
manages when you use governed rule management.

```toml
[modules.crs]
enabled = true
files   = ["/etc/waf/managed.conf"]   # one or more SecRule .conf files
```

## Resilience

Explicit posture for when the **WAF itself** is in trouble — see also
[Operations](08-operations.md#resilience-posture).

```toml
[resilience]
on_upstream_error   = "fail_closed"   # origin down/timeout → 502 (closed) | 503 (open, retryable)
on_internal_error   = "fail_open"     # a module panic must not take down the site
on_config_error     = "fail_open"     # a bad reload → keep last-good config
on_parser_limit     = "fail_closed"   # normalization failed → 400 (closed) | forward un-inspected (open)
upstream_timeout_ms = 30000
```

## Enterprise modules

All default-off, all opt-in, all additive to the same anomaly score.

### Cluster-wide rate limiting

Share one rate-limit budget across all WAF nodes via Redis (atomic server-side `try_acquire`). Sets
only *where* the bucket state lives; the policy stays in [`[rate_limit]`](#rate-limiting).

```toml
[enterprise]
redis_url = "redis://10.0.0.5:6379"   # absent ⇒ in-memory single-node store
pool_size = 32
fail_open = true                       # Redis error at RUNTIME: true = allow | false = deny.
                                       # An unreachable Redis at BOOT is always fatal.
```

`WAF_REDIS_URL` overrides `redis_url` for ops/CI. See the [enterprise README](../README.md) for the
atomicity and fail-open rationale.

### IP reputation + threat-intel feed

A `Phase::Connection` module reads the client IP's reputation from the same Redis (keyspace
`rep:<ip>`) and contributes to the score. A background **feed** populates that keyspace from IP lists.
Both require `redis_url`.

```toml
[enterprise.reputation]
enabled             = true
malicious_severity  = "critical"   # a malicious IP alone can cross the threshold
suspicious_severity = "warning"

[enterprise.reputation.feed]
enabled               = true
refresh_interval_secs = 300         # single-writer: one node per cycle fetches (distributed lock)
lock_ttl_secs         = 90

[[enterprise.reputation.feed.sources]]
kind     = "http"                   # "file" (local path) | "http" (HTTPS URL)
location = "https://example.com/blocklist.txt"
verdict  = "malicious"              # malicious | suspicious
```

Entries expire (TTL) so a de-listed IP ages out and a dead feed degrades to *Unknown* (fail-safe).
v1 handles exact IPs only (CIDRs are skipped with a warning).

### Curated CRS content

Loads curated rule content (CVE/app/evasion signatures: Log4Shell, Spring4Shell, cloud-metadata
SSRF, webshells, `.git`/`.env` exposure, …) through the core CRS engine. Additive to the same score.

```toml
[enterprise.crs_curated]
enabled = true
```

### GraphQL / gRPC schema enforcement

Validate every operation against your app's **real schema**. A field/type/method the real client never
sends is a probing signal → adds to the score (schema *governance*, not baseline detection). The schema
file is mandatory when enabled, and validated at boot (fatal if missing/invalid).

```toml
[enterprise.schema_enforcement]
enabled                = true
schema_path            = "/etc/waf/app.graphql"   # SDL; boot-fatal if missing/invalid
paths                  = ["/graphql"]
parse_error_severity   = "warning"
unknown_field_severity = "critical"

[enterprise.grpc_schema_enforcement]
enabled                 = true
descriptor_path         = "/etc/waf/app.bin"      # FileDescriptorSet from protoc/buf
unknown_method_severity = "critical"
decode_error_severity   = "warning"
flag_unknown_fields     = false                    # opt-in (protobuf tolerates unknown fields by design)
```

### OpenAPI positive security

Validate every REST/JSON request under the guarded path prefixes against your app's **real OpenAPI
spec** (3.0 or 3.1, as a JSON file). Routing uses the normalized path (decoded, traversal resolved),
so encoding tricks do not move a request out of scope; requests outside `paths` are left alone.

Two families of signals, both additive to the anomaly score:

- **Unknown surface** — `schema-api-unknown-route` (a path the spec does not declare) and
  `schema-api-method-not-allowed` (a declared path, undeclared method), scored with
  `unknown_route_severity`. This is the strong probing signal.
- **Contract violations** on a known operation — `schema-api-unknown-param`,
  `schema-api-missing-required`, `schema-api-type-violation`, `schema-api-unknown-property`,
  `schema-api-content-type` (a body that is not `application/json` / `+json` where the spec
  expects JSON), `schema-api-body-parse-error` — scored with the lower `violation_severity`.

Injection inside a parameter value (SQLi, XSS…) is still caught by the core detection modules; this
module checks the *shape* of the request, not its content. The spec is mandatory when enabled and
validated at boot (fatal if missing, invalid or not compilable). It is re-loaded on every config reload;
if the new spec is invalid the reload is aborted and the previous one stays active. The module never
fetches remote `$ref`s.

```toml
[enterprise.api_schema]
enabled                = true
spec_path              = "/etc/waf/openapi.json"   # OpenAPI 3.0/3.1, JSON; boot-fatal if missing/invalid
paths                  = ["/api"]                   # guarded path prefixes (default ["/api"])
unknown_route_severity = "critical"                 # undeclared path or method
violation_severity     = "warning"                  # contract violation on a declared operation
strict_params          = true                       # flag query parameters not declared for the operation
strict_body            = true                       # treat request bodies as additionalProperties:false
                                                    # even where the spec does not say so
```

With the default scores (warning = 3, critical = 6, block threshold 5), one contract violation alone
does not block, two different ones do, and an unknown route or method blocks on its own. To roll out
safely, run in `mode = "detection-only"` first and watch the `schema-api-*` hits in the decision log. If a client legitimately
sends fields your spec does not list, set `strict_body = false` (or fix the spec) rather than lowering
the severities.

### Bot / client-integrity detection

Native cross-header heuristics. v1 flags **browser impersonation**: a User-Agent that claims a modern
browser but sends no `Sec-Fetch-*` headers is a client pretending to be a browser (a curl/requests bot
doesn't send Fetch-Metadata). Additive (never a hard reject).

```toml
[enterprise.bot_detection]
enabled                        = true
browser_impersonation_severity = "critical"
```

### Signed WASM plugins

The OPEN `[modules.wasm]` runtime loads unsigned `.wasm` best-effort. This adds a **trust gate**:
verify a detached minisign signature (Ed25519, or post-quantum SLH-DSA) against `trusted_keys` before
loading. A signed plugin that fails verification is **boot-fatal** (fail-closed).

```toml
[enterprise.wasm]
enabled      = true
exclusive    = true                         # reject any populated OPEN [modules.wasm] (lockdown)
trusted_keys = ["RWQ...base64-minisign-pubkey..."]

[[enterprise.wasm.plugins]]
wasm_path = "/etc/waf/denylist.wasm"
sig_path  = "/etc/waf/denylist.wasm.minisig"
config    = "block=/admin"
```

Sign with `minisign -Sm plugin.wasm` (→ `plugin.wasm.minisig`); the `trusted_keys` entry is the base64
line from the `.pub`. `trusted_keys` may mix Ed25519 and SLH-DSA keys: a signature verifies only under
a key of its own algorithm.

### Request capture

Capture the **full denied request** (method/path/query, headers, cookies, body) so the control-plane
event drill-down can show exactly what was blocked — not just the metadata the decision-log carries.
Optional, **off by default**, and it does **not** touch the data path: a pure observer buffers each
request in a bounded ring off-path, and a background shipper posts the captured denied requests to the
control plane on a **dedicated side-channel** (never the decision-log/Vector — the body never travels
in logs). Overflow is dropped, never back-pressured onto the proxy.

It is **raw by default**, so treat it like a secret store: redact sensitive names here, keep the
control-plane retention short (see [§4](04-control-plane.md)), and know that viewing a capture is
RBAC-gated (`ViewCaptures`, operator+) and written to the signed audit log.

```toml
[enterprise.capture]
enabled          = true
controlplane_url = "http://waf-controlplane:9600"  # the shipper appends /ingest/captures
token_env        = "WAF_CAPTURE_TOKEN"             # env holding the ingest bearer — never the token here
max_body_bytes   = 65536                            # bodies over this are truncated + flagged
ring_capacity    = 1024                             # ring bounds: entries …
ring_bytes       = 33554432                         #   … total bytes (32 MiB) …
ring_ttl_ms      = 5000                             #   … and TTL before an unshipped capture is evicted
queue_capacity   = 256                              # shipper backlog; full ⇒ drop (never block the proxy)

# Names replaced with ***REDACTED*** node-side (case-insensitive). Empty = raw. The redacted VALUE
# never leaves the node — only the redacted names are reported, to drive the UI banner.
[enterprise.capture.redaction]
headers     = ["cookie", "authorization", "set-cookie"]
body_fields = ["password", "token", "secret", "card"]
```

The ingest bearer comes from the environment (`WAF_CAPTURE_TOKEN`), matching the control plane's
`WAF_CP_API_TOKEN` (ingest is bearer-gated). Enabling capture without a `controlplane_url` is
boot-fatal (a capture that can never ship is a silent misconfiguration).

**Scope:** connection-phase rejects (rate limit) and parser-limit `400`s happen *before* inspection, so
those events keep metadata only — there is no captured body for them.

Next: [Control plane & dashboard](04-control-plane.md).
