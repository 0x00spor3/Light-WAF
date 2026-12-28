# SPDX-License-Identifier: Apache-2.0
# ClusterFuzzLite build image: the OSS-Fuzz Rust builder (nightly toolchain, cargo-fuzz, libFuzzer),
# pinned by digest, with this repository copied in. build.sh compiles the cargo-fuzz targets in fuzz/.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:d00c92d66544aff1f020219c68ea9c5fabfd1dce786b4a7fefe1a3672d14ebff
COPY . $SRC/light-waf
WORKDIR $SRC/light-waf
COPY .clusterfuzzlite/build.sh $SRC/
