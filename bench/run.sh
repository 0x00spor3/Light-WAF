#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Light WAF benchmark: latency/throughput overhead and detection quality, against no WAF and against
# ModSecurity + OWASP CRS. Needs only Docker (and bash). See README.md for the methodology.
#
#   ./run.sh                      # everything, results in results/<timestamp>/
#   SKIP_GOTESTWAF=1 ./run.sh     # performance only
#   SKIP_PERF=1 ./run.sh          # detection only
#
#   ./run.sh --base IMG --candidate IMG [--allow-same-build]
#                                 # A/B: gotestwaf on both images and a per-request diff; the
#                                 # performance runs measure the candidate only
#   ./run.sh ... --identity-only  # record the image identities (and, in A/B, check them), then stop
#
# Tunables (environment): PERF_TARGETS, DETECTION_TARGETS, RATE, CONNECTIONS, DURATION, WARMUP,
# WAF_CPUS, BACKEND_CPUS, LOADGEN_CPUS, LIGHTWAF_IMAGE (or LIGHTWAF_VERSION, a ghcr.io tag). Every
# image is pinned in .env.
set -euo pipefail

# The whole script is one block, so bash parses it before running it: editing this file during a
# (long) run cannot change what the run does.
{
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1

usage() {
  sed -n '7,18p' "$0" | sed 's/^# \{0,1\}//'
}

BASE_IMAGE=""
CANDIDATE_IMAGE=""
ALLOW_SAME_BUILD=""
IDENTITY_ONLY=""
while [ $# -gt 0 ]; do
  case $1 in
    --base|--candidate)
      if [ $# -lt 2 ] || [ -z "$2" ]; then echo "error: $1 needs an image" >&2; exit 2; fi
      if [ "$1" = --base ]; then BASE_IMAGE=$2; else CANDIDATE_IMAGE=$2; fi
      shift 2 ;;
    --base=*) BASE_IMAGE=${1#*=}; shift ;;
    --candidate=*) CANDIDATE_IMAGE=${1#*=}; shift ;;
    --allow-same-build) ALLOW_SAME_BUILD=1; shift ;;
    --identity-only) IDENTITY_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
if { [ -n "$BASE_IMAGE" ] && [ -z "$CANDIDATE_IMAGE" ]; } || { [ -z "$BASE_IMAGE" ] && [ -n "$CANDIDATE_IMAGE" ]; }; then
  echo "error: --base and --candidate go together" >&2
  exit 2
fi
if [ -n "$ALLOW_SAME_BUILD" ] && [ -z "$BASE_IMAGE" ]; then
  echo "error: --allow-same-build is only for an A/B run (--base IMG --candidate IMG)" >&2
  exit 2
fi

# The pinned images: .env, the file compose reads too. A variable already in the environment wins.
if [ -z "${LIGHTWAF_IMAGE:-}" ] && [ -n "${LIGHTWAF_VERSION:-}" ]; then
  export LIGHTWAF_IMAGE="ghcr.io/0x00spor3/waf-enterprise:$LIGHTWAF_VERSION"
fi
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}
  case $line in ''|'#'*) continue ;; esac
  key=${line%%=*}
  if [ -z "${!key+x}" ]; then export "$key=${line#*=}"; fi
done < .env

AB=""
if [ -n "$BASE_IMAGE" ]; then
  AB=1
  export LIGHTWAF_IMAGE=$CANDIDATE_IMAGE
  export LIGHTWAF_BASE_IMAGE=$BASE_IMAGE
  export COMPOSE_PROFILES=ab   # starts the lightwaf-base service
fi

PERF_TARGETS=${PERF_TARGETS:-"direct lightwaf lightwaf-strict modsec-pl1 modsec-pl2"}
# modsec-strict blocks the clean benchmark requests, so it is measured for detection only.
ALL_SERVICES="lightwaf lightwaf-strict modsec-pl1 modsec-pl2 modsec-strict"
if [ -n "$AB" ]; then
  DETECTION_TARGETS=${DETECTION_TARGETS:-"lightwaf-base lightwaf lightwaf-strict modsec-pl1 modsec-pl2 modsec-strict"}
  ALL_SERVICES="lightwaf-base $ALL_SERVICES"
else
  DETECTION_TARGETS=${DETECTION_TARGETS:-"lightwaf lightwaf-strict modsec-pl1 modsec-pl2 modsec-strict"}
fi
RATE=${RATE:-250}               # fixed-rate runs: requests per second, sustainable by every target
CONNECTIONS=${CONNECTIONS:-64}
DURATION=${DURATION:-30s}
WARMUP=${WARMUP:-5s}
export WAF_CPUS=${WAF_CPUS:-0-1}
export BACKEND_CPUS=${BACKEND_CPUS:-2}
LOADGEN_CPUS=${LOADGEN_CPUS:-3-5}

NETWORK=light-waf-bench_default

RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
OUT="results/$RUN_ID"
mkdir -p "$OUT/perf" "$OUT/gotestwaf" "$OUT/identity"
# Absolute host path for bind mounts (Git Bash on Windows needs the Windows form).
OUT_ABS=$(cd "$OUT" && { pwd -W 2>/dev/null || pwd; })

log() { printf '\n== %s\n' "$*"; }
log "Results: $OUT"

# A Light WAF image comes from the local store (a candidate built here exists nowhere else); a
# published one is pulled only if it is missing. Never another image in its place.
ensure_local_image() {
  if docker image inspect "$1" > /dev/null 2>&1; then return 0; fi
  log "$1 is not in the local store: pulling it"
  if ! docker pull -q "$1" > /dev/null; then
    echo "error: image $1 is neither in the local store nor in the registry" >&2
    exit 1
  fi
}

field() { sed -n "s/^$2=//p" "$1" | head -n1; }

# identity <name> <image>: writes $OUT/identity/<name>.txt — the image, the sha256 of its binary,
# and its build-info (or fingerprint=none). The runtime image is distroless: it is never run, the
# files are copied out of a created (not started) container.
identity() {
  local name=$1 img=$2 dir="$OUT/identity/$1.tmp" cid sha
  mkdir -p "$dir"
  cid=$(docker create "$img")
  if ! docker cp "$cid:/usr/local/bin/waf-enterprise" "$dir/waf-enterprise" > /dev/null; then
    docker rm "$cid" > /dev/null
    echo "error: $img has no /usr/local/bin/waf-enterprise" >&2
    exit 1
  fi
  docker cp "$cid:/usr/local/share/waf-enterprise/build-info" "$dir/build-info" > /dev/null 2>&1 || true
  docker rm "$cid" > /dev/null
  sha=$(docker run --rm -v "$OUT_ABS/identity/$name.tmp:/x:ro" "$ALPINE_IMAGE" sha256sum /x/waf-enterprise | cut -d' ' -f1)
  {
    echo "image=$img"
    echo "image_id=$(docker image inspect --format '{{.Id}}' "$img")"
    echo "binary_sha256=$sha"
    if [ -f "$dir/build-info" ]; then tr -d '\r' < "$dir/build-info"; else echo "fingerprint=none"; fi
  } > "$OUT/identity/$name.txt"
  rm -rf "$dir"
  sed 's/^/   /' "$OUT/identity/$name.txt"
}

# An A/B run of one build against itself measures nothing. Refuse it when the binaries are the same
# (sha256), or when both images say they were built from the same clean sources. The sha256 is what
# catches a candidate built from stale cached outputs: its fingerprint is new, its binary is not.
check_same_build() {
  local b=$1 c=$2 reason=""
  if [ "$(field "$b" binary_sha256)" = "$(field "$c" binary_sha256)" ]; then
    reason="base and candidate contain the same binary (sha256 $(field "$b" binary_sha256))"
  elif [ "$(field "$b" fingerprint)" != none ] && [ "$(field "$b" fingerprint)" = "$(field "$c" fingerprint)" ] \
    && [ "$(field "$b" dirty)" = false ] && [ "$(field "$c" dirty)" = false ]; then
    reason="base and candidate were built from the same clean sources (fingerprint $(field "$b" fingerprint))"
  fi
  [ -z "$reason" ] && return 0
  if [ -n "$ALLOW_SAME_BUILD" ]; then
    log "WARNING: $reason. Going on: --allow-same-build (a control run)."
    echo "same_build=$reason" >> "$OUT/identity/check.txt"
    return 0
  fi
  {
    echo
    echo "REFUSED: $reason."
    echo "  An A/B run of one build against itself measures nothing; nothing was measured."
    echo "  If the candidate should differ, rebuild it (./build-image.sh <tag> <tree>): a build that"
    echo "  reused stale cached outputs gives exactly this. For a control run, pass --allow-same-build."
    echo "  Identities: $OUT/identity/"
  } >&2
  exit 3
}

if [ -n "$IDENTITY_ONLY" ]; then
  ensure_local_image "$ALPINE_IMAGE"
else
  # Third-party images only, pinned by digest (.env). Light WAF images are never pulled from here.
  log "Pulling the third-party images"
  docker compose pull -q backend modsec-pl1 modsec-pl2 modsec-strict
  for img in "$OHA_IMAGE" "$GOTESTWAF_IMAGE" "$PYTHON_IMAGE" "$CURL_IMAGE" "$ALPINE_IMAGE"; do
    docker pull -q "$img" > /dev/null
  done
fi
log "Image identities"
if [ -n "$AB" ]; then
  ensure_local_image "$BASE_IMAGE"
  ensure_local_image "$CANDIDATE_IMAGE"
  echo "base:"; identity base "$BASE_IMAGE"
  echo "candidate:"; identity candidate "$CANDIDATE_IMAGE"
  check_same_build "$OUT/identity/base.txt" "$OUT/identity/candidate.txt"
else
  ensure_local_image "$LIGHTWAF_IMAGE"
  echo "lightwaf:"; identity lightwaf "$LIGHTWAF_IMAGE"
fi
if [ -n "$IDENTITY_ONLY" ]; then
  log "Done (--identity-only): $OUT/identity/"
  exit 0
fi

url_of() {
  case "$1" in
    direct) echo "http://backend:80" ;;
    *)      echo "http://$1:8080" ;;
  esac
}

# Requests a browser would send: realistic headers and a cookie, so the WAF inspects a normal amount
# of input — not a bare GET with a tool User-Agent.
BROWSER_HEADERS=(
  -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
  -H "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
  -H "Accept-Language: en-US,en;q=0.9,it;q=0.8"
  -H "Accept-Encoding: gzip, deflate, br"
  -H "Cookie: session=4f9c2a7e1b8d4c3fa6e5d2c1b0a99887; theme=dark; consent=analytics%3D0%26ads%3D0"
  -H "Sec-Fetch-Dest: document" -H "Sec-Fetch-Mode: navigate" -H "Sec-Fetch-Site: same-origin"
)
POST_BODY='{"customer":{"name":"Ada Lovelace","email":"ada@example.com","address":{"street":"12 St James Square","city":"London","zip":"SW1Y 4JH"}},"items":[{"sku":"BK-1843","qty":1,"note":"gift wrap, please"},{"sku":"PN-0042","qty":3,"note":""}],"coupon":"AUTUMN-10","comment":"Leave it with the neighbour if nobody is home."}'

# scenario name -> oha arguments (minus the base URL)
scenario_args() {
  local base=$1
  case "$2" in
    clean-get)  echo "GET"  "$base/api/products?category=books&sort=price&page=2&q=ada+lovelace+biography" ;;
    clean-post) echo "POST" "$base/api/orders" ;;
    attack)     echo "GET"  "$base/search?q=1%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--%20" ;;
  esac
}

oha() {
  # $1 = output file (or empty), rest = oha arguments
  local out=$1; shift
  if [ -n "$out" ]; then
    docker run --rm --network "$NETWORK" --cpuset-cpus "$LOADGEN_CPUS" "$OHA_IMAGE" \
      --no-tui --output-format json "$@" > "$out"
  else
    docker run --rm --network "$NETWORK" --cpuset-cpus "$LOADGEN_CPUS" "$OHA_IMAGE" \
      --no-tui "$@" > /dev/null
  fi
}

run_scenario() {
  local target=$1 scenario=$2 mode=$3
  local base; base=$(url_of "$target")
  local method url
  read -r method url < <(scenario_args "$base" "$scenario")
  local extra=(-m "$method" "${BROWSER_HEADERS[@]}")
  if [ "$method" = POST ]; then extra+=(-T application/json -d "$POST_BODY"); fi

  local rate=()
  if [ "$mode" = fixed ]; then rate=(-q "$RATE" --latency-correction); fi

  oha "" -z "$WARMUP" -c "$CONNECTIONS" "${extra[@]}" "$url"
  oha "$OUT/perf/$target.$scenario.$mode.json" -z "$DURATION" -c "$CONNECTIONS" "${rate[@]}" "${extra[@]}" "$url"
}

wait_ready() {
  local target=$1 url; url=$(url_of "$target")
  for _ in $(seq 1 60); do
    # Any HTTP answer means it is up (a strict WAF may well answer this bare request with a 403).
    local code
    code=$(docker run --rm --network "$NETWORK" "$CURL_IMAGE" -s -o /dev/null -w '%{http_code}' "$url/" 2>/dev/null || true)
    if [ -n "$code" ] && [ "$code" != 000 ]; then return 0; fi
    sleep 1
  done
  echo "$target did not become ready" >&2
  exit 1
}

container_of() { docker compose ps -q "$1"; }

if [ -n "$AB" ]; then
  log "Starting the stack (A/B: base $BASE_IMAGE, candidate $CANDIDATE_IMAGE)"
else
  log "Starting the stack (Light WAF $LIGHTWAF_IMAGE)"
fi
# --pull never: every image is local by now; compose must not resolve a Light WAF image elsewhere.
docker compose up -d --force-recreate --pull never

for t in direct $ALL_SERVICES; do wait_ready "$t"; done

log "Recording the environment"
# One key=value per line; image.* values are "<reference> <digest>".
{
  echo "run_id=$RUN_ID"
  echo "mode=$([ -n "$AB" ] && echo ab || echo single)"
  [ -n "$ALLOW_SAME_BUILD" ] && echo "allow_same_build=1"
  echo "rate=$RATE"
  echo "connections=$CONNECTIONS"
  echo "duration=$DURATION"
  echo "warmup=$WARMUP"
  echo "waf_cpus=$WAF_CPUS"
  echo "backend_cpus=$BACKEND_CPUS"
  echo "loadgen_cpus=$LOADGEN_CPUS"
  echo "docker=$(docker version --format '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}')"
  echo "host_cpus=$(docker info --format '{{.NCPU}}')"
  echo "host_mem_bytes=$(docker info --format '{{.MemTotal}}')"
  echo "kernel=$(docker info --format '{{.KernelVersion}}')"
  echo "os=$(docker info --format '{{.OperatingSystem}}')"
  echo "cpu_model=$(docker run --rm "$ALPINE_IMAGE" sh -c "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'" 2>/dev/null || echo unknown)"
  for svc in backend $ALL_SERVICES; do
    echo "image.$svc=$(docker inspect --format '{{.Config.Image}} {{.Image}}' "$(container_of "$svc")")"
  done
  echo "image.loadgen=$OHA_IMAGE $(docker image inspect --format '{{.Id}}' "$OHA_IMAGE")"
  echo "image.gotestwaf=$GOTESTWAF_IMAGE $(docker image inspect --format '{{.Id}}' "$GOTESTWAF_IMAGE")"
  for f in "$OUT"/identity/*.txt; do
    [ "$(basename "$f")" = check.txt ] && continue
    n=$(basename "$f" .txt)
    echo "identity.$n=$(field "$f" binary_sha256) $(field "$f" fingerprint)"
  done
} > "$OUT/env.txt"

if [ -z "${SKIP_PERF:-}" ]; then
  for t in $PERF_TARGETS; do
    for s in clean-get clean-post attack; do
      # Without a WAF the "attack" is just another request to the backend; keep it for reference.
      for m in fixed max; do
        log "perf: $t / $s / $m"
        run_scenario "$t" "$s" "$m"
      done
    done
    if [ "$t" != direct ]; then
      docker stats --no-stream --format '{{.MemUsage}}' "$(container_of "$t")" \
        | awk '{print $1}' > "$OUT/perf/$t.memory.txt"
    fi
  done
fi

if [ -z "${SKIP_GOTESTWAF:-}" ]; then
  for t in $DETECTION_TARGETS; do
    log "gotestwaf: $t"
    # 403 = blocked by a rule; 400 = rejected as malformed/over-limit. Both mean "did not reach the
    # app", for every WAF alike.
    docker run --rm --network "$NETWORK" -v "$OUT_ABS/gotestwaf:/app/reports" "$GOTESTWAF_IMAGE" \
      --url "$(url_of "$t")/" --wafName "$t" --noEmailReport \
      --blockStatusCodes 403,400 --skipWAFIdentification \
      --reportFormat json --reportPath /app/reports --reportName "$t" \
      > "$OUT/gotestwaf/$t.log" 2>&1 || echo "gotestwaf exited non-zero for $t (see $t.log)"
  done
fi

log "Summarising"
docker run --rm -v "$(cd . && { pwd -W 2>/dev/null || pwd; }):/bench" -w /bench "$PYTHON_IMAGE" \
  python3 summarize.py "results/$RUN_ID"

docker compose down
log "Done: $OUT/summary.md"
exit 0
}
