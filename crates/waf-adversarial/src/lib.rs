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
//! `waf-adversarial` binary). Shrinking, replay, findings and baselines arrive in PR-5.

pub mod ablated;
pub mod cli;
pub mod fitness;
pub mod mutator;
pub mod oracle;
pub mod outcome_class;
pub mod prepare;
pub mod probe;
pub mod prng;
pub mod report;
pub mod search;
pub mod seeds;
pub mod sql_lex;

pub use ablated::{AblatedOracle, AblatedRule, CommentCollapse};
pub use fitness::Fitness;
pub use oracle::{Decision, Eval, Oracle, OutcomeClass, PipelineOracle, PrefilterViolation};
pub use outcome_class::{Class, Outcome};
pub use probe::{Channel, MultipartPart, Probe};
pub use prng::Xoshiro256StarStar;
pub use search::{Mode, Run, SearchConfig, SeedRun};
pub use seeds::Seed;
