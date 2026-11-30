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
//! PR-2 scope (skeleton): [`probe`] (channel + owned payload), [`oracle`] (real pipeline,
//! full + fast, `PREFILTER_UNSOUND` check), [`ablated`] (rule-table oracle), [`prng`]
//! (internal PRNG + stream derivation), [`seeds`] (TOML loader + corpus import) and
//! [`cli`] (argument parsing for the `waf-adversarial` binary). Mutators, search,
//! fitness, shrinking and baselines arrive in later PRs.

pub mod ablated;
pub mod cli;
pub mod mutator;
pub mod oracle;
pub mod probe;
pub mod prng;
pub mod seeds;
pub mod sql_lex;

pub use ablated::{AblatedOracle, AblatedRule, CommentCollapse};
pub use oracle::{Decision, Eval, Oracle, OutcomeClass, PipelineOracle, PrefilterViolation};
pub use probe::{Channel, MultipartPart, Probe};
pub use prng::Xoshiro256StarStar;
pub use seeds::Seed;
