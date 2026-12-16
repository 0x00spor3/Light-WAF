#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The stale target/ cache incident, on the real Dockerfile.enterprise. Two trees from HEAD:
#   A: as is, mtimes "now", built first;
#   B: plus a changed log string in a library crate (waf-proxy), every mtime 2 hours in the past,
#      i.e. older than the outputs A leaves in the shared target/ cache.
# Builds A then B and checks that B's binary differs from A's and holds B's string, then that
# run.sh's identity check lets the pair through.
#
#   tests/stale-cache.sh                         # the Dockerfile of the working tree: must pass
#   tests/stale-cache.sh --dockerfile <path>     # another one, e.g. the pre-fix Dockerfile: the
#                                                # incident reproduces, and run.sh must refuse the pair
#
# Slow: two release builds of the workspace crates (~1 min each with a warm dependency cache).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
REPO=$(cd .. && { pwd -W 2>/dev/null || pwd; })

DOCKERFILE="$REPO/Dockerfile.enterprise"
EXPECT_INCIDENT=""
if [ "${1:-}" = --dockerfile ]; then DOCKERFILE=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); EXPECT_INCIDENT=1; fi

MARK="configuration reloaded (stale-cache test)"
PREFIX=benchtest-stale
# The host form of the path (docker is a native program on Windows, Git Bash).
tmp=$(cd "$(mktemp -d)" && { pwd -W 2>/dev/null || pwd; })
# shellcheck disable=SC2329 # called by the EXIT trap below
cleanup() {
  rm -rf "$tmp"
  docker rmi "$PREFIX:a" "$PREFIX:b" > /dev/null 2>&1 || true
}
trap cleanup EXIT
winpath() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }); }

mkdir -p "$tmp/A" "$tmp/B"
git -C "$REPO" archive HEAD | tar -x -C "$tmp/A"
cp "$DOCKERFILE" "$tmp/A/Dockerfile.enterprise"
cp -R "$tmp/A/." "$tmp/B"
grep -q '"configuration reloaded"' "$tmp/B/crates/waf-proxy/src/lib.rs"
sed -i "s/\"configuration reloaded\"/\"$MARK\"/" "$tmp/B/crates/waf-proxy/src/lib.rs"
find "$tmp/A" -type f -exec touch {} +
find "$tmp/B" -type f -exec touch -d '2 hours ago' {} +

for t in A B; do
  echo ">> building tree $t"
  # A unique VCS_REF re-runs the compiling RUN (it is declared before it) while BuildKit may still
  # reuse an earlier COPY layer: the worst case for mtimes.
  docker build -q -f "$(winpath "$tmp/$t")/Dockerfile.enterprise" --build-arg "VCS_REF=stale-cache-test-$$-$t" -t "$PREFIX:$(echo $t | tr AB ab)" "$(winpath "$tmp/$t")" > /dev/null
done

# sha256 and the marker, from the binaries copied out of the images (distroless: never run them).
for t in a b; do
  cid=$(docker create "$PREFIX:$t")
  docker cp "$cid:/usr/local/bin/waf-enterprise" "$tmp/bin-$t" > /dev/null
  docker rm "$cid" > /dev/null
done
alpine=$(sed -n 's/^ALPINE_IMAGE=//p' .env | tr -d '\r')
read -r sha_a sha_b mark_a mark_b < <(docker run --rm -v "$(winpath "$tmp"):/t:ro" "$alpine" sh -c \
  "echo \$(sha256sum /t/bin-a | cut -c1-64) \$(sha256sum /t/bin-b | cut -c1-64) \
   \$(grep -c -a -F '$MARK' /t/bin-a) \$(grep -c -a -F '$MARK' /t/bin-b)")
echo "A: sha256 $sha_a, marker $mark_a"
echo "B: sha256 $sha_b, marker $mark_b"

check=0
out=$(./run.sh --identity-only --base "$PREFIX:a" --candidate "$PREFIX:b" 2>&1) || check=$?
rm -rf "$(printf '%s\n' "$out" | sed -n 's/^== Results: //p' | head -n1)"
echo "run.sh identity check: exit $check"

if [ -n "$EXPECT_INCIDENT" ]; then
  # Another Dockerfile (the pre-fix one): expect an image that does not hold its own code, and, when
  # the two binaries are the same, run.sh refusing the pair. Which image goes wrong depends on the
  # cache's history: BuildKit can reuse an earlier COPY layer of the same content, with that
  # earlier transfer's mtimes, so even tree A can be "older" than outputs already in the cache.
  if { [ "$mark_a" != 0 ] || [ "$mark_b" = 0 ]; } && { [ "$sha_a" != "$sha_b" ] || [ "$check" = 3 ]; }; then
    [ "$mark_a" != 0 ] && echo "incident reproduced: A's image holds B's code"
    [ "$mark_b" = 0 ] && echo "incident reproduced: B's image holds A's code"
    [ "$sha_a" = "$sha_b" ] && echo "same binary in both images: refused by run.sh (exit $check)"
    exit 0
  fi
  echo "this Dockerfile did not reproduce the incident (or run.sh did not refuse the same binary)"
  exit 1
fi
if [ "$sha_a" != "$sha_b" ] && [ "$mark_a" = 0 ] && [ "$mark_b" -ge 1 ] && [ "$check" = 0 ]; then
  echo "ok: each image holds its own tree's code"
  exit 0
fi
echo "FAIL: an image does not hold its own tree's code (the stale-cache incident)"
printf '%s\n' "$out"
exit 1
