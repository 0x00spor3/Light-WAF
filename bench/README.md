<!-- SPDX-License-Identifier: Apache-2.0 -->

# Benchmark

A reproducible comparison of Light WAF with no WAF at all and with the reference open-source WAF,
**ModSecurity v3 + OWASP Core Rule Set**. It measures the two things anyone evaluating a WAF asks:

1. **What does it cost?** Added latency and maximum throughput, on clean traffic and on attacks.
2. **What does it catch?** Attacks blocked and legitimate requests wrongly blocked, measured with
   [gotestwaf](https://github.com/wallarm/gotestwaf).

Everything runs in Docker from images pinned by digest ([`.env`](.env)); the only requirements are
Docker and bash.

```sh
cd bench
./run.sh                      # ~25 minutes; results in results/<timestamp>/summary.md
SKIP_GOTESTWAF=1 ./run.sh     # performance only
SKIP_PERF=1 ./run.sh          # detection only

# A/B: is a change neutral on gotestwaf? (see "A/B runs")
./build-image.sh lightwaf-bench:base /path/to/main-worktree
./build-image.sh lightwaf-bench:cand ..
./run.sh --base lightwaf-bench:base --candidate lightwaf-bench:cand
```

The latest published results, with the machine they ran on, are on
[lightwaf.org/benchmarks](https://lightwaf.org/benchmarks).

## What runs

| Container | Image | Role |
|---|---|---|
| `backend` | `nginx:1.27.5-alpine` | Answers `200 ok` to every request, as cheaply as possible, so the numbers are the WAF's. |
| `lightwaf` | `ghcr.io/0x00spor3/waf-enterprise:1.0.8` (`LIGHTWAF_IMAGE`) | Light WAF, the recommended baseline ([`lightwaf.toml`](lightwaf.toml): `examples/balanced.toml`, PL2, threshold 5, all 15 detection modules) without the per-IP rate limit. |
| `lightwaf-base` | the `--base` image | A/B runs only: the base image with `lightwaf`'s configuration, while `lightwaf` runs the candidate. Detection only. |
| `lightwaf-strict` | same as `lightwaf` | The strict profile ([`lightwaf-strict.toml`](lightwaf-strict.toml): the detection settings of `examples/strict.toml`, PL4, threshold 3), for high-value targets. |
| `modsec-pl1` | `owasp/modsecurity-crs:4.30.0-nginx-…` | ModSecurity + CRS 4.30 as shipped: paranoia 1, inbound anomaly threshold 5. |
| `modsec-pl2` | same | The same at paranoia 2, which is closer to Light WAF's PL2 baseline. |
| `modsec-strict` | same | The CRS at the strict profile's settings: paranoia 4, inbound threshold 3. **Detection only**: at this level the CRS also blocks the clean benchmark requests (it is meant to run with rule exclusions), so its latency would be the latency of a deny. |
| load generator | `ghcr.io/hatoo/oha:1.16.0` | HTTP load, with coordinated-omission correction on fixed-rate runs. |
| detection | `wallarm/gotestwaf:0.5.8` | Attack and false-positive test sets. |

**Fairness rules.**

- Every WAF gets the **same CPU set** (`WAF_CPUS`, default 2 CPUs), and only one WAF is under load at a
  time. The backend and the load generator have their own CPUs, so they never compete with the WAF.
- Both WAFs inspect **requests only**. Light WAF does not inspect responses, so ModSecurity's response
  body inspection is turned off.
- Both use their **shipped logging**. Nothing is tuned to win: no rule exclusions, no custom
  thresholds beyond the documented defaults.
- In gotestwaf, a `403` (blocked by a rule) and a `400` (rejected as malformed) both count as
  blocked, for every WAF. Light WAF uses `400` for requests it refuses to parse.

## Performance

Three request shapes, each sent to every target:

| Scenario | Request |
|---|---|
| `clean-get` | A browser-like `GET` with a query string and eight headers, a cookie among them. |
| `clean-post` | The same headers plus a ~400-byte JSON order body. |
| `attack` | A `GET` carrying a SQL injection (`1' UNION SELECT …`). The WAF blocks it, so the backend is never reached. This measures the cost of a deny. |

The clean requests must reach the backend through every target in the performance runs, otherwise
the row would time a deny; `summary.md` flags any clean request that was not answered `200`. (The
first version of `clean-get` searched for `q=history of computing`: CRS PL2 blocked it, reading
`history` as a Unix command. That is a real false positive, but it made the PL2 latency row
meaningless, so the query was changed.)

Each scenario runs twice per target, after a warm-up:

- **Fixed rate** (`RATE`, default 250 req/s, `CONNECTIONS` 64): latency percentiles at a load every
  target can sustain. *Added p99* is the target's p99 minus the backend-direct p99. A target that
  cannot keep up with the rate is marked **saturated**: its latency is then mostly queueing time.
- **Maximum rate** (no rate limit, 64 connections): the throughput ceiling, also as a percentage of
  backend-direct.

Memory is the WAF container's usage after its load runs.

## Detection

gotestwaf sends its attack test sets (SQLi, XSS, path traversal, RCE, SSTI, XXE, LDAP, NoSQL, mail
injection, SSI, CRLF, …, each through several encodings and placements) and a **true-negative** set of
legitimate requests that look suspicious. The report scores the share of attacks blocked
(true-positive) and of legitimate requests let through (true-negative).

## Read this before quoting the numbers

- **Light WAF was developed against gotestwaf.** Its detection modules were tuned by running gotestwaf
  and closing the bypasses it found (see `ARCHITECTURE.md`). The CRS was not tuned against
  gotestwaf. That makes the detection comparison favourable to Light WAF by construction; treat the
  gotestwaf score as a regression measure for Light WAF more than as an independent ranking. An
  independent dataset is on the to-do list.
- **One ModSecurity stack.** The numbers are those of ModSecurity v3 — libmodsecurity 3.0.17 with
  the nginx connector 1.0.4 and CRS 4.30.0, from the official `owasp/modsecurity-crs` image — not of
  ModSecurity in general. ModSecurity v2 on Apache, or the CRS on another engine, will perform
  differently.
- **The CRS and Light WAF use different paranoia scales.** PL2 in one is not PL2 in the other; several
  CRS levels are shown for that reason.
- **The strict profiles trade false positives for coverage.** gotestwaf's legitimate-request set is
  small (141 texts), so a perfect true-negative score there does not mean zero false positives on
  real traffic. Paranoia 4 with threshold 3 blocks on accumulated weak signals; run it in
  detection-only mode on your own traffic first. Neither WAF gets rule exclusions here, which is why
  the strict CRS blocks every legitimate request.
- **The machine matters.** Absolute numbers depend on the CPU, on whether Docker runs in a VM
  (Docker Desktop) or natively, and on the CPU sets. Compare targets within a run, not across runs.
  Every run records its environment (`env.txt`): CPU model, Docker, kernel, and the digest of every
  image.
- **One backend, one host.** This measures the WAF's own cost on a loopback network. It does not model
  a real application, TLS, or a network between client and WAF.

## Pinned images

Every image the benchmark runs is pinned by digest in [`.env`](.env), as `<name>:<tag>@sha256:<digest>`:
the tag is for the reader, the digest decides what runs. It is the one place: docker compose reads it
on its own (it is the project's `.env`), and `run.sh` reads it too. A variable set in the environment
wins over the file (`LIGHTWAF_IMAGE=… ./run.sh`). The build images of `Dockerfile.enterprise` (the
BuildKit frontend, the Rust toolchain, distroless) are pinned in the Dockerfile itself.

- **Light WAF's default image** (`LIGHTWAF_IMAGE`, a single-image run) is the latest release.
  **On every release, update the bench's default digest** in `.env`.
- To update a pin: `docker buildx imagetools inspect <name>:<tag>` prints the digest of the tag (the
  index digest, the one to pin); put it in `.env` with the date in the comment. Rolling tags
  (`alpine:3.21`) move on their own, so their pin is the only thing that keeps two runs comparable.

`run.sh` pulls only the third-party images. The Light WAF images come from the local Docker store:
a candidate built on this machine exists nowhere else. A published image is pulled only if it is
missing. An image that is neither local nor in its registry is an error, never replaced by another.
(Before this, `docker compose pull` pulled every service: with a locally built candidate it stopped at
`manifest unknown` on the Light WAF tag, and the error was mistaken for a missing CRS tag.)

## A/B runs

```sh
./run.sh --base IMG --candidate IMG [--allow-same-build] [--identity-only]
```

- **Detection** runs gotestwaf on both images, with the same configuration (`lightwaf.toml`):
  `lightwaf-base` is the base, `lightwaf` the candidate. `summary.md` gets an "A/B" section with:
  - both identities;
  - attacks blocked and legitimate requests passed for each image;
  - the **requests that differ**. Each request is identified by payload, placeholder, encoder, set
    and case, and its outcome is compared. The full list is in `gotestwaf/ab-diff.csv`.
- **Performance** (oha) measures the candidate only, as in a single-image run.
- Without `--base`/`--candidate`, `run.sh` works as before, on one image.

Build the images with [`build-image.sh`](build-image.sh) `<tag> [<tree>]`. It builds
`Dockerfile.enterprise` from a source tree, with that tree's commit and dirty flag.

### Build identity

Each image built from `Dockerfile.enterprise` carries `/usr/local/share/waf-enterprise/build-info`.
The file is written in the same `RUN` that compiles the binary:

```
version=1.0.11
fingerprint=<sha256 over the sorted per-file sha256 of Cargo.toml, Cargo.lock and crates/>
commit=<VCS_REF build arg, or unknown>
dirty=<true|false|unknown: VCS_DIRTY, uncommitted changes in that same scope>
```

- The fingerprint is computed in the build on the copied files, not from `.git` (the build context
  has no `.git`). It describes the bytes that were compiled: the same commit checked out with CRLF
  gives another fingerprint, and another binary.
- `build-image.sh` also copies the values into labels, `org.lightwaf.build.*`.
- `run.sh` never runs an image to read its identity. It copies the binary and the file out of a
  created container (`docker create` + `docker cp`; the runtime image is distroless). It writes
  `identity/<name>.txt` in the results: the image, its id, the **sha256 of the binary**, and the
  file's fields. An image without the file (releases up to 1.0.8) gets `fingerprint=none`.

### The same-build refusal

Before any measurement, an A/B run is **refused** (exit 3, nothing measured) when:

- the two binaries have the **same sha256**; or
- both images report the **same fingerprint** and both are **`dirty=false`**.

A run of one build against itself measures nothing. `--allow-same-build` lets it through, for a
**control run** (main against main). The run is then marked in `env.txt` and in `summary.md`.

- **The fingerprint alone cannot catch the incident below.** It describes the copied sources, and
  these do not prove that every library was recompiled from them. The sha256 of the binary does
  catch it.
- The images differ only if the compiled code differs. A change that never reaches the binary (a
  README) gives the same sha256 and is refused, rightly.

### The stale-cache incident

`Dockerfile.enterprise` keeps `target/` in a BuildKit cache mount, and cargo decides freshness by
mtime. An image built from another tree had left outputs newer than the edited sources, so the
candidate was linked from them: it held `main`'s binary.

- **The fix:** the build now `touch`es the copied sources in the same `RUN` as cargo, with the cache
  mount `sharing=locked`. The argument, step by step, is in a comment in the Dockerfile.
- **The cost:** ~25 s per build, the ~14 workspace crates. Dependencies stay cached.

### Tests

- `tests/lint.sh`: shellcheck, in the pinned image.
- `tests/check-identity.sh`: the refusal rules, on tiny fake images, in a few seconds. Its last
  case runs `run.sh` without the check and expects it to go on (the bite).
- `tests/stale-cache.sh`: the incident on the real Dockerfile. It builds a tree, then the same
  tree with a changed log string and older mtimes, and checks that the second binary is rebuilt.
  With `--dockerfile <pre-fix Dockerfile>`, it shows that the old Dockerfile reproduces the
  incident and that `run.sh` refuses the pair.

## Corrections welcome

Maintain one of the compared projects, or think the setup is unfair to it? Open an issue: we'll fix
the setup, re-run, and say on the results page what changed.

## Tunables

| Variable | Default | |
|---|---|---|
| `PERF_TARGETS` | `direct lightwaf lightwaf-strict modsec-pl1 modsec-pl2` | Targets of the performance runs. |
| `DETECTION_TARGETS` | `lightwaf lightwaf-strict modsec-pl1 modsec-pl2 modsec-strict` | Targets of the gotestwaf runs. |
| `RATE` | `250` | Requests per second for the fixed-rate runs. |
| `CONNECTIONS` | `64` | Concurrent connections. |
| `DURATION` / `WARMUP` | `30s` / `5s` | Per-run measurement and warm-up time. |
| `WAF_CPUS` / `BACKEND_CPUS` / `LOADGEN_CPUS` | `0-1` / `2` / `3-5` | CPU sets (`docker --cpuset-cpus` syntax). |
| `LIGHTWAF_IMAGE` | see `.env` (1.0.8, by digest) | Light WAF image of a single-image run. `LIGHTWAF_VERSION=<tag>` still works: it means `ghcr.io/0x00spor3/waf-enterprise:<tag>`. |

## Files

- `run.sh`: starts the stack, runs everything, writes `results/<timestamp>/`.
- `summarize.py`: turns a run directory into `summary.md` and `summary.json`.
- `.env`: every image, pinned by digest.
- `build-image.sh`: builds a Light WAF image from a source tree, for an A/B run.
- `docker-compose.yml`, `backend.conf`, `lightwaf.toml`, `lightwaf-strict.toml`: the stack.
- `tests/`: shellcheck, the refusal rules, the stale-cache incident.
- `results/` — local runs, not committed. The published run is the site's `src/data/benchmark.json`
  (a run's `summary.json`, copied as is).
