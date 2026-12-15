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
pub mod xss;

use std::fmt;

use crate::prng::Xoshiro256StarStar;
use crate::probe::{Channel, Probe};

pub use sqli::{
    decodes, encodings_of, move_assumption, s10_channel, s11_glued_keyword, s1_line_comment, s2_parens, s3_keyword,
    s4_tautology, s6_block_comment, s7_whitespace_case, sqli_mutators,
};
pub use xss::{
    x1_event_handler, x2_no_paren_call, x3_alt_vector, x4_separator, x5_scheme_obfuscation, x6_midtoken,
    strips_controls_conflict, x7_channel, xss_mutators,
};

/// The grammar a set of mutators works over: its token and injection-context types, and
/// how a payload is lexed, re-rendered and read from a seed. One implementation per
/// target family — [`Sql`] (SQLi mutators, [`crate::sql_lex`]) and [`Html`] (XSS
/// mutators, [`crate::html_lex`]) — so [`Subject`], [`Mutator`], [`Mutation`] and
/// [`mutate`] are shared by both. `= Sql` is the default everywhere, so the SQLi code
/// (and the PR-5 search over it) is byte-for-byte unchanged by this generalization.
pub trait Lang: Sized + 'static {
    /// A lexed token (a contiguous slice of the payload, owned).
    type Token: Clone + Eq + fmt::Debug + Send + Sync;
    /// Where a payload starts (SQL code / string context; HTML body / attribute / URL).
    type Context: Copy + Eq + fmt::Debug + fmt::Display + Send + Sync;
    /// Lex a payload starting in `context`. Total and lossless.
    fn lex(payload: &str, context: Self::Context) -> Vec<Self::Token>;
    /// Lex a payload whose context is unknown, without guessing (the conservative
    /// consensus; see each lexer's `lex_auto`).
    fn lex_auto(payload: &str) -> (Self::Context, Vec<Self::Token>);
    /// Re-render a token stream (the inverse of [`Lang::lex`]).
    fn render(tokens: &[Self::Token]) -> String;
    /// The context a seed's `context` field names, or `None` (left to [`Lang::lex_auto`]).
    fn context_from_seed(context: &str) -> Option<Self::Context>;
}

/// The SQLi grammar ([`crate::sql_lex`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sql;

impl Lang for Sql {
    type Token = crate::sql_lex::Token;
    type Context = crate::sql_lex::LexContext;
    fn lex(payload: &str, context: Self::Context) -> Vec<Self::Token> {
        crate::sql_lex::lex(payload, context)
    }
    fn lex_auto(payload: &str) -> (Self::Context, Vec<Self::Token>) {
        crate::sql_lex::lex_auto(payload)
    }
    fn render(tokens: &[Self::Token]) -> String {
        crate::sql_lex::render(tokens)
    }
    fn context_from_seed(context: &str) -> Option<Self::Context> {
        crate::sql_lex::LexContext::from_seed_context(context)
    }
}

/// The XSS grammar ([`crate::html_lex`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Html;

impl Lang for Html {
    type Token = crate::html_lex::Token;
    type Context = crate::html_lex::LexContext;
    fn lex(payload: &str, context: Self::Context) -> Vec<Self::Token> {
        crate::html_lex::lex(payload, context)
    }
    fn lex_auto(payload: &str) -> (Self::Context, Vec<Self::Token>) {
        crate::html_lex::lex_auto(payload)
    }
    fn render(tokens: &[Self::Token]) -> String {
        crate::html_lex::render(tokens)
    }
    fn context_from_seed(context: &str) -> Option<Self::Context> {
        crate::html_lex::LexContext::from_seed_context(context)
    }
}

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
    /// A legacy / non-standard browser behaviour an XSS variant relies on: a URL scheme
    /// in a legacy attribute (`background`, `lowsrc`, `dynsrc`, `code`, `codebase`) that
    /// a modern HTML5 browser does not navigate. A modern browser is NOT an assumption
    /// (it is the default target, [`Backend::None`]); this one stays OUT of the PR gate
    /// and only appears in the report (plan §2.3 "LegacyBrowser"). Declared last so the
    /// SQL variants' `Ord` / `strongest` ordering is unchanged.
    LegacyBrowser,
    /// PR-6b: the APPLICATION removes markup / control bytes from the value before it
    /// renders it (a sanitizer that strips tags, a filter that drops C0 controls). An X6
    /// variant (a mid-token tag or a NUL inside a handler name) is not executed by a
    /// browser as such — the tokenizer ends the tag at the inserted `<…>` and replaces a
    /// NUL in a name with U+FFFD — so it is the same attack only under this assumption.
    /// App-side (strength 3): out of the PR gate. Declared last: no other order changes.
    AppStripsMarkup,
    /// PostgreSQL 14 or earlier, and ONLY that: a numeric literal followed by a keyword with
    /// no separator (`1union`, `1.5or`, `1e0from`) is read as the literal then the keyword
    /// there; PostgreSQL 15+ rejects it ("trailing junk after numeric literal", release notes
    /// 15, E.21.2) and MySQL / MariaDB read a digit-led word as an identifier (FIX-8 §3). Set
    /// by S11 only. Distinct from [`Backend::Postgres`], which any supported PostgreSQL reads.
    /// A dialect (strength 1). Declared last: no other order changes.
    Postgres14,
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
    /// How strong the assumption is: 0 = none (any backend), 1 = a dialect the PR gate may
    /// judge (MySQL, Postgres, [`Backend::Postgres14`], [`Backend::MultiStatement`]; the gate
    /// file lists the ones it does), 2 = other dialects, 3 =
    /// an application-side behaviour (double decoding, base64, HPP, IIS,
    /// [`Backend::AppDecode`]).
    pub fn strength(self) -> u8 {
        match self {
            Backend::None => 0,
            Backend::MySql | Backend::Postgres | Backend::Postgres14 | Backend::MultiStatement => 1,
            Backend::Mssql | Backend::Sqlite | Backend::LegacyBrowser => 2,
            Backend::DoubleDecode
            | Backend::Base64Url
            | Backend::HppConcat
            | Backend::Iis
            | Backend::AppDecode(_)
            | Backend::AppStripsMarkup => 3,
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
            Backend::LegacyBrowser => f.write_str("legacy-browser"),
            Backend::AppStripsMarkup => f.write_str("app-strips-markup"),
            Backend::Postgres14 => f.write_str("postgres<=14"),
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

/// What the payload needs, beyond being rendered, for its code to run. Reported per point
/// (via [`Mutator::interaction`]) so the PR-6b gate can decide whether to count gated
/// forms (plan §2.3: "alcuni handler richiedono interazione").
///
/// The label describes the handler / vector the variant carries under its NATURAL
/// trigger setup: `onfocusin` assumes a focusable element with `autofocus`, `onloadstart`
/// a media element with a source, `onbegin` an SVG `<animate>` / `<set>`. A form that only
/// renames a handler does not add that setup; whether the payload actually has it is for
/// PR-6b to check on the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interaction {
    /// Runs on its own while the page loads (`onpageshow`, `onbegin`,
    /// `onfocusin`+`autofocus`, `<details open ontoggle>`).
    None,
    /// Needs a gesture on the element: a click, a tap, a manual focus
    /// (`onclick`, `ontouchstart`, a link whose `href` is a `javascript:` URL).
    UserGesture,
    /// Needs a navigation of the page itself: the fragment changes (`onhashchange`) or
    /// the user leaves the page (`onunload`). No gesture on the element, but not on load
    /// either.
    Navigation,
}

impl fmt::Display for Interaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Interaction::None => "none",
            Interaction::UserGesture => "user-gesture",
            Interaction::Navigation => "navigation",
        })
    }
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
/// Generic over the grammar [`Lang`] (defaulting to [`Sql`], so the SQLi code is
/// unchanged). The four std traits are hand-written: a derive would wrongly bound `L`
/// instead of `L::Token` / `L::Context`.
pub struct Subject<L: Lang = Sql> {
    pub channel: Channel,
    pub context: L::Context,
    pub tokens: Vec<L::Token>,
}

impl<L: Lang> Clone for Subject<L> {
    fn clone(&self) -> Self {
        Self { channel: self.channel.clone(), context: self.context, tokens: self.tokens.clone() }
    }
}
impl<L: Lang> fmt::Debug for Subject<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subject")
            .field("channel", &self.channel)
            .field("context", &self.context)
            .field("tokens", &self.tokens)
            .finish()
    }
}
impl<L: Lang> PartialEq for Subject<L> {
    fn eq(&self, other: &Self) -> bool {
        self.channel == other.channel && self.context == other.context && self.tokens == other.tokens
    }
}
impl<L: Lang> Eq for Subject<L> {}

impl<L: Lang> Subject<L> {
    /// Lex `probe`'s payload in `context`, or in the most plausible context when `None`
    /// ([`Lang::lex_auto`]).
    pub fn from_probe(probe: &Probe, context: Option<L::Context>) -> Self {
        let (context, tokens) = match context {
            Some(ctx) => (ctx, L::lex(&probe.payload, ctx)),
            None => L::lex_auto(&probe.payload),
        };
        Self { channel: probe.channel.clone(), context, tokens }
    }

    /// From a seed, using its `context` field when it names one.
    pub fn from_seed(seed: &crate::Seed) -> Self {
        Self::from_probe(&seed.probe, L::context_from_seed(&seed.context))
    }

    pub fn payload(&self) -> String {
        L::render(&self.tokens)
    }

    pub fn to_probe(&self) -> Probe {
        Probe::new(self.channel.clone(), self.payload())
    }

    /// Same channel and context, new tokens.
    pub fn with_tokens(&self, tokens: Vec<L::Token>) -> Self {
        Self { channel: self.channel.clone(), context: self.context, tokens }
    }
}

/// A deterministic payload transformation (plan §2.3). Generic over the grammar it
/// mutates ([`Sql`] for the S* mutators, [`Html`] for the X* mutators).
pub trait Mutator<L: Lang = Sql>: Send + Sync {
    /// Stable id (`s4-tautology`, `x1-event-handler`, …): recorded in findings, so never
    /// renamed.
    fn id(&self) -> &'static str;
    /// Detection modules the mutator targets (the SQLi default; XSS mutators override it).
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
    /// What the variant of point `p` on `s` needs to run ([`Interaction`]). It takes the
    /// subject because a form that keeps the seed's handler (`fill-name`, a separator, a
    /// channel move) inherits that handler's label. Default: [`Interaction::None`] (the
    /// SQLi mutators: not applicable). XSS mutators override it per [`Point::form`].
    fn interaction(&self, s: &Subject<L>, p: &Point) -> Interaction {
        let _ = (s, p);
        Interaction::None
    }
    /// Every application point on `s`, in a deterministic order. Empty = not applicable.
    fn points(&self, s: &Subject<L>) -> Vec<Point>;
    /// Apply one point returned by [`Mutator::points`] on the same subject.
    fn apply(&self, s: &Subject<L>, p: &Point) -> Subject<L>;
    /// Every form name [`Mutator::points`] can produce, in a fixed order, no duplicates.
    /// DECLARED, not discovered on payloads, so it is a property of the mutator alone: the PR
    /// gate fingerprints the registry (ids, order, forms) into its parameters
    /// ([`registry_fingerprint`]). `tests/mutators.rs` checks every point's form is listed.
    fn forms(&self) -> Vec<&'static str>;
}

/// `forms` in order, each once (forms shared by two tables of a mutator).
pub(crate) fn unique_forms(forms: impl IntoIterator<Item = &'static str>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for f in forms {
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}

/// FNV-1a over a mutator registry: every mutator's id and declared forms, in registry order
/// (length-prefixed, so no two registries encode alike). A mutator added, removed, reordered,
/// renamed, or given a form changes it. Recorded in the PR gate's parameters
/// (`GateParams::mutator_registry`).
pub fn registry_fingerprint<L: Lang>(mutators: &[Box<dyn Mutator<L>>]) -> String {
    let mut bytes = Vec::new();
    let mut field = |b: &[u8]| {
        bytes.extend_from_slice(&(b.len() as u64).to_le_bytes());
        bytes.extend_from_slice(b);
    };
    field(b"waf-adversarial/mutator-registry");
    for m in mutators {
        field(m.id().as_bytes());
        let forms = m.forms();
        field(&(forms.len() as u64).to_le_bytes());
        for f in forms {
            field(f.as_bytes());
        }
    }
    format!("{:016x}", crate::prng::fnv1a64(&bytes))
}

/// The result of one mutation step. Generic over the grammar, like [`Subject`].
pub struct Mutation<L: Lang = Sql> {
    pub mutator: &'static str,
    pub point: Point,
    /// Index of `point` in [`Mutator::points`] of the subject it was applied to.
    pub index: usize,
    /// How many points the mutator offered there.
    pub of: usize,
    pub subject: Subject<L>,
}

impl<L: Lang> Clone for Mutation<L> {
    fn clone(&self) -> Self {
        Self { mutator: self.mutator, point: self.point, index: self.index, of: self.of, subject: self.subject.clone() }
    }
}
impl<L: Lang> fmt::Debug for Mutation<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mutation")
            .field("mutator", &self.mutator)
            .field("point", &self.point)
            .field("index", &self.index)
            .field("of", &self.of)
            .field("subject", &self.subject)
            .finish()
    }
}
impl<L: Lang> PartialEq for Mutation<L> {
    fn eq(&self, other: &Self) -> bool {
        self.mutator == other.mutator
            && self.point == other.point
            && self.index == other.index
            && self.of == other.of
            && self.subject == other.subject
    }
}
impl<L: Lang> Eq for Mutation<L> {}

/// Apply `m` at a point chosen by `rng` (uniform over [`Mutator::points`]); `None` when
/// the mutator has no point on `s`. Deterministic given the RNG state.
pub fn mutate<L: Lang>(m: &dyn Mutator<L>, s: &Subject<L>, rng: &mut Xoshiro256StarStar) -> Option<Mutation<L>> {
    let points = m.points(s);
    if points.is_empty() {
        return None;
    }
    let index = rng.below(points.len() as u64) as usize;
    let point = points[index];
    Some(Mutation { mutator: m.id(), point, index, of: points.len(), subject: m.apply(s, &point) })
}
