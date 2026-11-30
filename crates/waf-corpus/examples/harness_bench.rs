// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Per-evaluation cost: `run_case` (fresh pipeline every call) vs one reused
//! [`Harness`] (F1 plan, PR-1). On-demand, no extra deps (`std::time::Instant` only):
//!
//! ```text
//! cargo run -p waf-corpus --example harness_bench            # debug (profile overrides apply)
//! cargo run --release -p waf-corpus --example harness_bench  # release reference
//! ```
//!
//! Sample: a fixed, deterministic slice of the corpus (every `STRIDE`-th case that runs
//! at PL3), so numbers are comparable across builds and profile overrides. Reported:
//! mean wall time per evaluation for `run_case` and for `Harness::eval` (full and fast
//! path), the one-off `Harness::new` and lazy `ContentPrefilter::new` costs, and the
//! speedup.

use std::hint::black_box;
use std::time::Instant;

use waf_corpus::{cases, run_case, FieldRef, Harness, RunResult, BASELINE_PARANOIA};
use waf_core::SeverityScores;
use waf_detection::ContentPrefilter;

const PL: u8 = 3;
/// Take every STRIDE-th eligible case: spreads the sample across all modules/channels.
const STRIDE: usize = 10;
/// Passes of the whole sample through ONE harness (amortises timer noise).
const HARNESS_PASSES: usize = 200;

fn main() {
    assert_eq!(PL, BASELINE_PARANOIA, "sample is defined at the baseline PL");
    let sample: Vec<_> = cases::all()
        .into_iter()
        .filter(|c| c.min_pl <= PL)
        .step_by(STRIDE)
        .collect();
    let n = sample.len();

    // run_case: one fresh config + pipeline + normalizer per call (as the corpus does).
    let start = Instant::now();
    for case in &sample {
        match black_box(run_case(case, PL)) {
            RunResult::Ran(outcome) => {
                black_box(outcome);
            }
            RunResult::Skipped => unreachable!("sample filtered on min_pl"),
        }
    }
    let run_case_ns = start.elapsed().as_nanos() as f64 / n as f64;

    // Harness: built once, then reused for every evaluation.
    let start = Instant::now();
    let harness = Harness::new(PL, SeverityScores::default());
    let new_ns = start.elapsed().as_nanos() as f64;
    // One-off cost of the prefilter, which `Harness` compiles lazily on the first fast
    // `eval` (so it is NOT part of `Harness::new` nor of a full-path `run_case`).
    let start = Instant::now();
    black_box(ContentPrefilter::new(PL));
    let prefilter_ns = start.elapsed().as_nanos() as f64;

    let time_eval = |fast: bool| {
        let start = Instant::now();
        for _ in 0..HARNESS_PASSES {
            for case in &sample {
                black_box(harness.eval(FieldRef::from(&case.field), fast));
            }
        }
        start.elapsed().as_nanos() as f64 / (HARNESS_PASSES * n) as f64
    };
    let eval_full_ns = time_eval(false);
    let eval_fast_ns = time_eval(true);

    let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
    println!("harness_bench · {profile} · PL{PL} · sample {n} cases (stride {STRIDE})");
    println!("  run_case            {:>12.1} µs/eval", run_case_ns / 1e3);
    println!("  Harness::new        {:>12.1} µs (once)", new_ns / 1e3);
    println!("  ContentPrefilter    {:>12.1} µs (once, lazy)", prefilter_ns / 1e3);
    println!("  Harness::eval full  {:>12.1} µs/eval", eval_full_ns / 1e3);
    println!("  Harness::eval fast  {:>12.1} µs/eval", eval_fast_ns / 1e3);
    println!("  speedup (run_case / eval full) {:>8.0}×", run_case_ns / eval_full_ns);
}
