// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Mutators (plan §2.3): deterministic transformations of a payload into a variant the
//! backend reads the same way, used to measure whether detection still recognises it.
//!
//! A mutator works on a [`Subject`] — the payload as a token stream of the internal SQL
//! lexer ([`crate::sql_lex`]) plus its injection channel — so it only ever acts at token
//! boundaries and never inside a string, a quoted identifier or a comment. It enumerates
//! its application [`Point`]s; the choice among them comes from a PRNG passed in from
//! outside ([`mutate`]), so a run is reproducible from its seed. A mutator with no point
//! on a payload simply does not apply.
//!
//! Every point carries its own backend assumption ([`Backend`]) and whether the variant
//! is exactly equivalent or only equivalent for the attack: a finding is always reported
//! together with the assumption it relies on (plan §2.3).

pub mod sqli;

use std::fmt;

use crate::prng::Xoshiro256StarStar;
use crate::probe::{Channel, Probe};
use crate::sql_lex::{lex, lex_auto, render, LexContext, Token};

pub use sqli::{
    s10_channel, s1_line_comment, s2_parens, s3_keyword, s4_tautology, s6_block_comment, s7_whitespace_case,
    sqli_mutators,
};

/// What the backend must be for the variant to mean what the seed meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Backend {
    /// Standard SQL: every supported dialect reads it the same way.
    None,
    MySql,
    Postgres,
    Mssql,
    Sqlite,
    /// The application percent-decodes the value a second time.
    DoubleDecode,
    /// The application base64url-decodes the value.
    Base64Url,
    /// The application concatenates repeated parameters (ASP.NET style).
    HppConcat,
    /// IIS / classic ASP (`%uXXXX`).
    Iis,
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Backend::None => "none",
            Backend::MySql => "mysql",
            Backend::Postgres => "postgres",
            Backend::Mssql => "mssql",
            Backend::Sqlite => "sqlite",
            Backend::DoubleDecode => "double-decode",
            Backend::Base64Url => "base64url",
            Backend::HppConcat => "hpp-concat",
            Backend::Iis => "iis",
        })
    }
}

/// How faithful a variant is to the seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Semantics {
    /// Same meaning for the backend (under the point's [`Backend`]).
    Exact,
    /// Same attack capability, different result set (e.g. `UNION ALL` keeps duplicates,
    /// `EXCEPT` turns an extraction into a boolean probe).
    AttackEquivalent,
}

/// Whether a bypass found with this mutator is a finding or a bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Not cancelled by the normalizer: a bypass is a finding.
    Active,
    /// Already cancelled by the normalizer (plan §1.4): kept for NON-REGRESSION only; a
    /// bypass is a normalizer bug, not an expected result.
    Neutralized,
}

/// One place (and way) a mutator can apply. `at` is a token index (or, for channel
/// moves, a target index) meaningful to the mutator that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    pub at: usize,
    /// Stable name of the form produced (`hash`, `union-paren`, `in-list`, …).
    pub form: &'static str,
    pub backend: Backend,
    pub semantics: Semantics,
}

/// A payload being mutated: its channel, the context it was lexed in and its tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub channel: Channel,
    pub context: LexContext,
    pub tokens: Vec<Token>,
}

impl Subject {
    /// Lex `probe`'s payload in `context`, or in the most plausible context when `None`
    /// ([`lex_auto`]).
    pub fn from_probe(probe: &Probe, context: Option<LexContext>) -> Self {
        let (context, tokens) = match context {
            Some(ctx) => (ctx, lex(&probe.payload, ctx)),
            None => lex_auto(&probe.payload),
        };
        Self { channel: probe.channel.clone(), context, tokens }
    }

    /// From a seed, using its `context` field when it names one.
    pub fn from_seed(seed: &crate::Seed) -> Self {
        Self::from_probe(&seed.probe, LexContext::from_seed_context(&seed.context))
    }

    pub fn payload(&self) -> String {
        render(&self.tokens)
    }

    pub fn to_probe(&self) -> Probe {
        Probe::new(self.channel.clone(), self.payload())
    }

    /// Same channel and context, new tokens.
    pub fn with_tokens(&self, tokens: Vec<Token>) -> Self {
        Self { channel: self.channel.clone(), context: self.context, tokens }
    }
}

/// A deterministic payload transformation (plan §2.3).
pub trait Mutator: Send + Sync {
    /// Stable id (`s4-tautology`, …): recorded in findings, so never renamed.
    fn id(&self) -> &'static str;
    /// Detection modules the mutator targets.
    fn modules(&self) -> &'static [&'static str] {
        &["sqli"]
    }
    /// The strongest backend assumption any of its forms needs; each [`Point`] states
    /// its own exact assumption.
    fn backend(&self) -> Backend;
    /// True when every form is [`Semantics::Exact`] by construction.
    fn preserves_semantics(&self) -> bool;
    fn status(&self) -> Status {
        Status::Active
    }
    /// Every application point on `s`, in a deterministic order. Empty = not applicable.
    fn points(&self, s: &Subject) -> Vec<Point>;
    /// Apply one point returned by [`Mutator::points`] on the same subject.
    fn apply(&self, s: &Subject, p: &Point) -> Subject;
}

/// The result of one mutation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    pub mutator: &'static str,
    pub point: Point,
    pub subject: Subject,
}

/// Apply `m` at a point chosen by `rng` (uniform over [`Mutator::points`]); `None` when
/// the mutator has no point on `s`. Deterministic given the RNG state.
pub fn mutate(m: &dyn Mutator, s: &Subject, rng: &mut Xoshiro256StarStar) -> Option<Mutation> {
    let points = m.points(s);
    if points.is_empty() {
        return None;
    }
    let point = points[rng.below(points.len() as u64) as usize];
    Some(Mutation { mutator: m.id(), point, subject: m.apply(s, &point) })
}
