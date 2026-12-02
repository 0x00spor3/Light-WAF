// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Offline adversarial payload search over the corpus harness (F1,
//! `docs/plans/F1_ADVERSARIAL_FUZZER_PLAN.md`).
//!
//! This crate is CORE tooling that is **never linked by the datapath** (`BOUNDARY.md`
//! §1.7; CI checks `cargo tree -p waf-proxy`). It evaluates payloads through the real
//! corpus pipeline ([`waf_corpus::Harness`]) and, for engine sanity tests, through an
//! emulation of the `sqli` module over a supplied rule table.
//!
//! Modules: [`probe`] (channel + owned payload), [`oracle`] (real pipeline, full + fast,
//! `PREFILTER_UNSOUND` check), [`ablated`] (rule-table oracle), [`prng`] (internal PRNG
//! and stream derivation), [`seeds`] (TOML loader + corpus import), [`sql_lex`] and
//! [`mutator`] (PR-3), [`prepare`] (seed → mutable subject), [`fitness`] and
//! [`outcome_class`] (what the search minimises / how an outcome is classified),
//! [`search`] (hill climbing), [`report`] (`report.md`) and [`cli`] (arguments of the
//! `waf-adversarial` binary); PR-5a: [`shrink`] (two-pass ddmin with the anti-degeneration
//! invariant), [`skeleton`] (normalized token skeleton), [`finding`] (fingerprint,
//! `findings.jsonl`), [`replay`] (`--replay`) and [`snippet`] (corpus snippets); PR-5b:
//! [`gate`] (fixed gate seeds, committed baseline, the PR gate and `--update-baseline`).

pub mod ablated;
pub mod cli;
pub mod finding;
pub mod html_lex;
pub mod html_target;
pub mod fitness;
pub mod gate;
pub mod mutator;
pub mod oracle;
pub mod outcome_class;
pub mod prepare;
pub mod probe;
pub mod prng;
pub mod replay;
pub mod report;
pub mod search;
pub mod seeds;
pub mod shrink;
pub mod skeleton;
pub mod snippet;
pub mod sql_lex;
pub mod target;
pub mod transport;

pub use ablated::{AblatedOracle, AblatedRule, CommentCollapse};
pub use finding::Finding;
pub use fitness::Fitness;
pub use oracle::{Decision, Eval, Oracle, OutcomeClass, PipelineOracle, PrefilterViolation, PIPELINE_ORACLE};
pub use outcome_class::{Class, Outcome};
pub use probe::{Channel, MultipartPart, Probe};
pub use prng::Xoshiro256StarStar;
pub use search::{Mode, Run, SearchConfig, SeedRun, UnitPanic};
pub use seeds::Seed;
pub use shrink::{ShrinkConfig, Shrunk};
pub use skeleton::SKELETON_VERSION;
