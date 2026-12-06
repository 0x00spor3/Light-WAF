// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! F1 M2 famiglia 5 — adversarial latency of the SQL comment collapse (block comments since
//! G-1, line comments `#…` / `-- …` followed by a line break since famiglia 5).
//!
//! The collapse builds a copy of every scanned value that holds a comment, scanned ALONGSIDE
//! the original, so its worst inputs are values full of comment openers: many line comments
//! with and without a line break after them, very long comment lines, line comments
//! alternating with block comments. Each input is a raw `text/plain` body just under the
//! default 1 MiB `max_body_size`, timed three ways: the SQLi module alone, the content
//! prefilter, and the full inspection path (`run_inspection_gated`).
//!
//! On-demand, not a CI gate, separate from the pinned `inspection` bench:
//! `cargo bench -p waf-corpus --bench sqli_adversarial -- --save-baseline <name>`.

use std::hint::black_box;
use std::time::Duration;

use criterion::{criterion_group, criterion_main, Criterion};
use waf_corpus::{corpus_pipeline, prepared_ctx, Field, RECOMMENDED_SEVERITY};
use waf_core::{Config, RequestContext, WafModule};
use waf_detection::{sqli::SqliModule, ContentPrefilter};

const PL: u8 = 3;
/// Just under the default `max_body_size` (1 MiB), so normalization accepts the body.
const BODY_BYTES: usize = 1_000_000;

fn fill(unit: &str, prefix: &str, suffix: &str) -> &'static str {
    let n = (BODY_BYTES - prefix.len() - suffix.len()) / unit.len();
    let s = format!("{prefix}{}{suffix}", unit.repeat(n));
    Box::leak(s.into_boxed_str())
}

fn inputs() -> Vec<(&'static str, &'static str)> {
    vec![
        ("hash-no-newline", fill("#x ", "", "")),
        ("dash-no-newline", fill("-- x ", "", "")),
        ("hash-newline-alternating", fill("#x\na ", "", "")),
        ("dash-newline-alternating", fill("-- x\na ", "", "")),
        ("long-comment-line", fill("A", "1 UNION#", "\nSELECT 1")),
        ("bare-hash-newline", fill("#\n", "", "")),
        ("block-and-line-mixed", fill("/*a*/#b\n-- c\n", "", "")),
        ("union-keyword-comment-repeat", fill("UNION#x\n", "", "SELECT")),
    ]
}

fn ctx_for(body: &'static str) -> RequestContext {
    let field = Field::RawBody { content_type: "text/plain", body };
    prepared_ctx(&field, PL, RECOMMENDED_SEVERITY).expect("body within limits must normalize")
}

fn bench(c: &mut Criterion) {
    let mut cfg = Config::default();
    cfg.waf.paranoia_level = PL;
    let mut sqli = SqliModule::new();
    sqli.init(&cfg);
    let prefilter = ContentPrefilter::new(PL);
    let pipeline = corpus_pipeline(PL, RECOMMENDED_SEVERITY);

    let mut g = c.benchmark_group("sqli_adversarial");
    g.sample_size(20).measurement_time(Duration::from_secs(5)).warm_up_time(Duration::from_secs(1));
    for (name, body) in inputs() {
        let mut ctx = ctx_for(body);
        g.bench_function(format!("module/{name}"), |b| b.iter(|| black_box(sqli.inspect(black_box(&ctx)))));
        g.bench_function(format!("prefilter/{name}"), |b| {
            b.iter(|| black_box(prefilter.is_candidate(black_box(&ctx))))
        });
        g.bench_function(format!("pipeline/{name}"), |b| {
            b.iter(|| {
                ctx.score = 0;
                ctx.score_contributions.clear();
                black_box(pipeline.run_inspection_gated(black_box(&mut ctx), true));
            })
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
