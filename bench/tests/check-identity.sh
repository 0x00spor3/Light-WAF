#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The same-build check of run.sh (--identity-only), on tiny fake images: a fake binary at
# /usr/local/bin/waf-enterprise and, optionally, a build-info file. Fast (no compilation), needs Docker.
#
# Bite: the last case runs a copy of run.sh without the check and expects it to go on, so this test
# fails if the check is removed or stops being reached.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

PREFIX=benchtest-identity
# The host form of the path (docker is a native program on Windows, Git Bash).
tmp=$(cd "$(mktemp -d)" && { pwd -W 2>/dev/null || pwd; })
cleanup() {
  rm -rf "$tmp" .run-nocheck.sh
  docker image ls --format '{{.Repository}}:{{.Tag}}' | grep "^$PREFIX:" | xargs -r docker rmi > /dev/null 2>&1 || true
}
trap cleanup EXIT

# fake <tag> <binary content> [<fingerprint> <dirty>]
fake() {
  local d="$tmp/$1"
  mkdir -p "$d"
  printf '%s' "$2" > "$d/waf-enterprise"
  if [ $# -ge 4 ]; then
    printf 'version=0.0.0\nfingerprint=%s\ncommit=test\ndirty=%s\n' "$3" "$4" > "$d/build-info"
    printf 'FROM scratch\nCOPY waf-enterprise /usr/local/bin/waf-enterprise\nCOPY build-info /usr/local/share/waf-enterprise/build-info\nCMD ["/usr/local/bin/waf-enterprise"]\n' > "$d/Dockerfile"
  else
    printf 'FROM scratch\nCOPY waf-enterprise /usr/local/bin/waf-enterprise\nCMD ["/usr/local/bin/waf-enterprise"]\n' > "$d/Dockerfile"
  fi
  docker build -q -t "$PREFIX:$1" "$(cd "$d" && { pwd -W 2>/dev/null || pwd; })" > /dev/null
}

fake binA       "code A" fp1 false
fake binA-newfp "code A" fp2 false   # the incident: a new fingerprint, the old binary
fake binB       "code B" fp2 false
fake binC-fp1   "code C" fp1 false   # a different binary claiming the same clean sources
fake binA-dirty "code A2" fp1 true
fake binB-dirty "code B2" fp1 true
fake plainA     "code A"
fake plainB     "code B"

failures=0
# expect <exit code> <grep pattern or -> <description> <run.sh args...>
expect() {
  local want=$1 pattern=$2 what=$3 got=0 out
  shift 3
  out=$(bash "${RUNNER:-run.sh}" --identity-only "$@" 2>&1) || got=$?
  # Remove the results directory this run created.
  rm -rf "$(printf '%s\n' "$out" | sed -n 's/^== Results: //p' | head -n1)"
  if [ "$got" = "$want" ] && { [ "$pattern" = - ] || printf '%s\n' "$out" | grep -q -- "$pattern"; }; then
    echo "ok   - $what (exit $got)"
  else
    echo "FAIL - $what: exit $got, wanted $want$([ "$pattern" = - ] || echo " and /$pattern/")"
    printf '%s\n' "$out" | sed 's/^/       /'
    failures=$((failures + 1))
  fi
}

expect 3 "same binary"            "same binary, new fingerprint: refused" --base "$PREFIX:binA" --candidate "$PREFIX:binA-newfp"
expect 0 "allow-same-build"       "same binary with --allow-same-build: goes on" --base "$PREFIX:binA" --candidate "$PREFIX:binA-newfp" --allow-same-build
expect 0 -                        "different binary and fingerprint: goes on" --base "$PREFIX:binA" --candidate "$PREFIX:binB"
expect 3 "same clean sources"     "different binary, same clean fingerprint: refused" --base "$PREFIX:binA" --candidate "$PREFIX:binC-fp1"
expect 0 -                        "same fingerprint but dirty: goes on" --base "$PREFIX:binA-dirty" --candidate "$PREFIX:binB-dirty"
expect 0 "fingerprint=none"       "no build-info, different binary: goes on" --base "$PREFIX:plainA" --candidate "$PREFIX:plainB"
expect 3 "same binary"            "no build-info, same binary: refused" --base "$PREFIX:plainA" --candidate "$PREFIX:binA"
expect 1 "neither in the local store nor in the registry" \
                                  "missing image: clear error, no fallback" --base "$PREFIX:binA" --candidate "$PREFIX:does-not-exist"
expect 2 "go together"            "--base without --candidate: usage error" --base "$PREFIX:binA"

# Bite: without the check, the incident's pair is not refused.
# shellcheck disable=SC2016 # literal $OUT: the pattern matches the source text of run.sh
sed 's/^  check_same_build "\$OUT/  : check_same_build "$OUT/' run.sh > .run-nocheck.sh
if [ "$(grep -c '^  : check_same_build' .run-nocheck.sh)" != 1 ]; then
  echo "FAIL - bite: could not remove the check from a copy of run.sh"
  failures=$((failures + 1))
else
  RUNNER=.run-nocheck.sh expect 0 - "bite: without the check the same binary goes on" \
    --base "$PREFIX:binA" --candidate "$PREFIX:binA-newfp"
fi

if [ "$failures" -gt 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo "all ok"
