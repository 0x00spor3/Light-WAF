# SPDX-License-Identifier: Apache-2.0
# ClusterFuzzLite build image: the OSS-Fuzz Rust builder (nightly toolchain, cargo-fuzz, libFuzzer),
# pinned by digest, with this repository copied in. build.sh compiles the cargo-fuzz targets in fuzz/.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:6f8e76ed447d22b110c981db608e20d9cd4d3a805d4276f356d28f8462314164
COPY . $SRC/light-waf
WORKDIR $SRC/light-waf
COPY .clusterfuzzlite/build.sh $SRC/
