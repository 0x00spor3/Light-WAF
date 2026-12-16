#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Build a Light WAF image (Dockerfile.enterprise) for the benchmark, from one source tree.
#
#   ./build-image.sh <tag> [<tree>]     # <tree> defaults to the repository this script is in
#
# - VCS_REF and VCS_DIRTY come from git in <tree>, when there is one ("unknown" otherwise). Dirty
#   looks only at what the image compiles (Cargo.toml, Cargo.lock, crates/), the same scope as the
#   fingerprint, so untracked notes in the root do not count.
# - The image carries its identity in /usr/local/share/waf-enterprise/build-info (written by the
#   Dockerfile, in the RUN that compiles). This script then copies it into labels, with a second
#   build that only adds them (FROM <image> + LABEL, no compilation):
#   org.lightwaf.build.{version,fingerprint,commit,dirty}.
set -euo pipefail
export MSYS_NO_PATHCONV=1

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: $0 <tag> [<tree>]" >&2
  exit 2
fi
TAG=$1
TREE=${2:-"$(dirname "$0")/.."}
# The host form of the path: git and docker are native programs on Windows (Git Bash).
TREE=$(cd "$TREE" && { pwd -W 2>/dev/null || pwd; })
[ -f "$TREE/Dockerfile.enterprise" ] || { echo "error: $TREE has no Dockerfile.enterprise" >&2; exit 1; }

if git -C "$TREE" rev-parse --git-dir > /dev/null 2>&1; then
  VCS_REF=$(git -C "$TREE" rev-parse HEAD)
  if [ -n "$(git -C "$TREE" status --porcelain --untracked-files=all -- Cargo.toml Cargo.lock crates)" ]; then
    VCS_DIRTY=true
  else
    VCS_DIRTY=false
  fi
else
  VCS_REF=unknown
  VCS_DIRTY=unknown
fi

echo ">> building $TAG from $TREE (commit $VCS_REF, dirty $VCS_DIRTY)"
docker build -f "$TREE/Dockerfile.enterprise" \
  --build-arg "VCS_REF=$VCS_REF" --build-arg "VCS_DIRTY=$VCS_DIRTY" \
  -t "$TAG" "$TREE"

# Read the identity back from the image itself (distroless: copy it out, never run the image).
# The host form of the path (docker is a native program on Windows, Git Bash).
tmp=$(cd "$(mktemp -d)" && { pwd -W 2>/dev/null || pwd; })
trap 'rm -rf "$tmp"' EXIT
cid=$(docker create "$TAG")
docker cp "$cid:/usr/local/share/waf-enterprise/build-info" "$tmp/build-info" > /dev/null
docker rm "$cid" > /dev/null
info() { sed -n "s/^$1=//p" "$tmp/build-info" | tr -d '\r'; }

printf 'FROM %s\nLABEL org.lightwaf.build.version="%s" org.lightwaf.build.fingerprint="%s" org.lightwaf.build.commit="%s" org.lightwaf.build.dirty="%s"\n' \
  "$TAG" "$(info version)" "$(info fingerprint)" "$(info commit)" "$(info dirty)" \
  | docker build -q -t "$TAG" - > /dev/null

echo ">> $TAG"
sed 's/^/   /' "$tmp/build-info"
