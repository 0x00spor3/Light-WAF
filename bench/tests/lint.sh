#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs shellcheck over the bench scripts, in the pinned koalaman/shellcheck image (../.env).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
img=$(sed -n 's/^SHELLCHECK_IMAGE=//p' .env | tr -d '\r')
root=$(pwd -W 2>/dev/null || pwd)
docker run --rm -v "$root:/mnt:ro" -w /mnt "$img" -x run.sh build-image.sh tests/*.sh
echo "shellcheck: clean"
