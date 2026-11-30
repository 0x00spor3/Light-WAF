# SPDX-License-Identifier: Apache-2.0
# ClusterFuzzLite build image: the OSS-Fuzz Rust builder (nightly toolchain, cargo-fuzz, libFuzzer),
# pinned by digest, with this repository copied in. build.sh compiles the cargo-fuzz targets in fuzz/.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:99ce521d18330119973205ac941a46f3aa5a1b13eb41d193127d1a1321e95c84
COPY . $SRC/light-waf
WORKDIR $SRC/light-waf
COPY .clusterfuzzlite/build.sh $SRC/
