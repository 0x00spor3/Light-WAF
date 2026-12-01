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
    decodes, encodings_of, move_assumption, s10_channel, s1_line_comment, s2_parens, s3_keyword, s4_tautology,
    s6_block_comment, s7_whitespace_case, sqli_mutators,
};

/// What the backend must be for the variant to mean what the seed meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Backend {
    /// Standard SQL: every supported dialect reads it the same way.
    None,
    MySql,
    Postgres,
    /// The driver / API executes several `;`-separated statements in one call (PHP
    /// `mysqli_multi_query`, PDO with emulated prepares, the Postgres simple-query
    /// protocol, MSSQL / SQLite batches): a stacked query is valid SQL in every
    /// dialect, but runs only there. Never set by a mutator: derived from the
    /// `stacked-query` feature of the MINIMIZED payload
    /// ([`crate::shrink::payload_backends`]).
    MultiStatement,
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
    /// The application decodes the value with this encoding although the WAF does not
    /// on the channel the value is in (S10 moving an encoded value to a channel the
    /// normalizer does not decode, e.g. base64 into a cookie: D3,
    /// `waf-normalizer/src/lib.rs:104-118`). An app-side assumption, never a dialect.
    AppDecode(Encoding),
}

/// An encoding the normalizer undoes on some channels only (see S10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encoding {
    /// Standard / URL-safe base64 (the normalizer's derived channel, `url::base64_derived`).
    Base64,
    /// `%XX` percent-encoding (`url::canonicalize_value`).
    Percent,
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Encoding::Base64 => "base64",
            Encoding::Percent => "percent",
        })
    }
}

impl Backend {
    /// How strong the assumption is: 0 = none (any backend), 1 = what the PR gate
    /// accepts (MySQL, Postgres, [`Backend::MultiStatement`]), 2 = other dialects, 3 =
    /// an application-side behaviour (double decoding, base64, HPP, IIS,
    /// [`Backend::AppDecode`]).
    pub fn strength(self) -> u8 {
        match self {
            Backend::None => 0,
            Backend::MySql | Backend::Postgres | Backend::MultiStatement => 1,
            Backend::Mssql | Backend::Sqlite => 2,
            Backend::DoubleDecode | Backend::Base64Url | Backend::HppConcat | Backend::Iis | Backend::AppDecode(_) => 3,
        }
    }

    /// The strongest of `backends` (by [`Backend::strength`], ties by the declaration
    /// order); [`Backend::None`] for an empty list.
    pub fn strongest(backends: &[Backend]) -> Backend {
        backends.iter().copied().max_by_key(|b| (b.strength(), *b)).unwrap_or(Backend::None)
    }

    /// The assumption a SEED carries on its own: the one dialect its `dialects` field
    /// names, if it names exactly one (`["mysql"]` → MySQL); `None` when it names none
    /// (imported corpus seeds) or several (valid on each of them).
    pub fn of_seed_dialects(dialects: &[String]) -> Backend {
        match dialects {
            [one] => match one.as_str() {
                "mysql" | "mariadb" => Backend::MySql,
                "postgres" | "postgresql" => Backend::Postgres,
                "mssql" => Backend::Mssql,
                "sqlite" => Backend::Sqlite,
                _ => Backend::None,
            },
            _ => Backend::None,
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Backend::None => f.write_str("none"),
            Backend::MySql => f.write_str("mysql"),
            Backend::Postgres => f.write_str("postgres"),
            Backend::MultiStatement => f.write_str("multi-statement"),
            Backend::Mssql => f.write_str("mssql"),
            Backend::Sqlite => f.write_str("sqlite"),
            Backend::DoubleDecode => f.write_str("double-decode"),
            Backend::Base64Url => f.write_str("base64url"),
            Backend::HppConcat => f.write_str("hpp-concat"),
            Backend::Iis => f.write_str("iis"),
            Backend::AppDecode(e) => write!(f, "app-decodes-{e}"),
        }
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
    /// Index of `point` in [`Mutator::points`] of the subject it was applied to.
    pub index: usize,
    /// How many points the mutator offered there.
    pub of: usize,
    pub subject: Subject,
}

/// Apply `m` at a point chosen by `rng` (uniform over [`Mutator::points`]); `None` when
/// the mutator has no point on `s`. Deterministic given the RNG state.
pub fn mutate(m: &dyn Mutator, s: &Subject, rng: &mut Xoshiro256StarStar) -> Option<Mutation> {
    let points = m.points(s);
    if points.is_empty() {
        return None;
    }
    let index = rng.below(points.len() as u64) as usize;
    let point = points[index];
    Some(Mutation { mutator: m.id(), point, index, of: points.len(), subject: m.apply(s, &point) })
}
