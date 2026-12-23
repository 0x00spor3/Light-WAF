# SPDX-License-Identifier: Apache-2.0
# ClusterFuzzLite build image: the OSS-Fuzz Rust builder (nightly toolchain, cargo-fuzz, libFuzzer),
# pinned by digest, with this repository copied in. build.sh compiles the cargo-fuzz targets in fuzz/.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:f17ba485c16f614eb1d19f8ca89bf8904b5ce6416f9a367617cd65e5107bf749
COPY . $SRC/light-waf
WORKDIR $SRC/light-waf
COPY .clusterfuzzlite/build.sh $SRC/
