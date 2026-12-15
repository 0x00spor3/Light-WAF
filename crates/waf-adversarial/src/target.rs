// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The language hooks of the search engine (PR-6b). The engine — seed preparation
//! ([`crate::prepare`]), the search ([`crate::search`]), the shrinking ([`crate::shrink`]),
//! findings, replay and the report — is generic over a [`Target`]: a mutation grammar
//! ([`Lang`]) plus what the engine needs to know about it. There are two:
//!
//! - [`Sql`]: every hook DELEGATES to the PR-3 / PR-5a functions, unchanged
//!   ([`crate::shrink::features`], [`crate::shrink::demutate`], [`crate::skeleton`], …).
//!   `= Sql` is the default type parameter everywhere, so the SQLi engine, the PR-5b gate
//!   and their output are byte-for-byte what they were;
//! - [`Html`]: the XSS hooks of [`crate::html_target`].
//!
//! A hook is a function of the token stream (or of the subject), never of the chain that
//! produced it: what a finding carries by ITSELF (attack features, payload assumptions,
//! interaction and trigger setup) is computed on the MINIMIZED payload.

use std::fmt;

use crate::mutator::{Backend, Html, Interaction, Lang, Sql, Subject};
use crate::shrink::Feature;

/// Whether the payload contains what its trigger needs to run (computed on the minimized
/// payload; see [`crate::html_target::trigger`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SetupState {
    /// The payload carries the trigger's setup itself (`autofocus` for `onfocusin`, `open`
    /// for `ontoggle`, `<body>` for `onpageshow`, a media element for `onloadstart`,
    /// `<animate>`/`<set>` for `onbegin`, …).
    Complete,
    /// The payload has its own tag but not the setup the trigger needs.
    Missing,
    /// The trigger lands on the APPLICATION's element (an attribute breakout with no tag of
    /// its own, or a URL the application reflects): whether it runs depends on that
    /// element, which the payload does not choose.
    AppTag,
}

impl fmt::Display for SetupState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SetupState::Complete => "complete",
            SetupState::Missing => "missing",
            SetupState::AppTag => "app-tag",
        })
    }
}

/// What a payload needs to run: the interaction and the state of its setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trigger {
    pub interaction: Interaction,
    pub setup: SetupState,
}

/// A mutation grammar the search engine can drive (see the module docs). The supertraits
/// let the engine's records (`Prepared<L>`, `SeedRun<L>`, `Shrunk<L>`) derive `Clone` /
/// `Debug` / `Eq`, whose derives bound the marker type itself; [`Sql`] and [`Html`] are
/// unit structs that have them all.
pub trait Target: Lang + Clone + fmt::Debug + PartialEq + Eq + Send + Sync {
    /// The detection module the grammar's mutators target.
    const MODULE: &'static str;
    /// Id of the channel-move mutator (its points are counted apart from the payload ones).
    const CHANNEL_MUTATOR: &'static str;
    /// Version of THIS grammar's skeleton rules and lexer: it enters the fingerprints of
    /// this module's findings only, so the versions of two modules never interfere.
    const SKELETON_VERSION: u32;
    /// What the report calls the value extracted from a raw channel.
    const VALUE_NOUN: &'static str;
    /// The example of a payload-borne assumption in the report's bypass section.
    const PAYLOAD_ASSUMPTION_NOTE: &'static str;
    /// Findings carry an interaction and a trigger setup ([`Target::trigger`]).
    const HAS_TRIGGER: bool;

    /// The context of a payload whose context could not be determined.
    fn unknown_context() -> Self::Context;
    fn is_unknown(ctx: Self::Context) -> bool {
        ctx == Self::unknown_context()
    }
    /// One opaque token holding `text` (a raw field the mutators must not enter).
    fn opaque(text: &str) -> Self::Token;
    /// The payload is a grammatically possible injection in `ctx`.
    fn plausible(tokens: &[Self::Token], ctx: Self::Context) -> bool;
    /// The input ends inside this token (an unterminated region).
    fn is_unterminated(t: &Self::Token) -> bool;
    /// A token the token pass never removes (the application's own region, an ambiguous
    /// region of an unknown context).
    fn is_fixed(t: &Self::Token) -> bool;
    /// `tokens` re-lex to exactly themselves in `ctx`.
    fn relexes(tokens: &[Self::Token], ctx: Self::Context) -> bool;
    /// Keeping `kept` (ascending indices) of `orig` gives a valid token stream (see
    /// [`crate::shrink`]); `open` = unterminated regions of `orig`.
    fn valid_reduction(orig: &[Self::Token], kept: &[usize], ctx: Self::Context, was_plausible: bool, open: usize)
        -> bool;
    /// The attack features of a token stream (anti-degeneration check (a)), by meaning.
    fn features(tokens: &[Self::Token]) -> Vec<Feature>;
    /// The same features by shape only: what check (a) was before FIX-9 D-5
    /// ([`crate::shrink::ShrinkConfig::semantic_features`] `= false`). Default: [`Target::features`]
    /// (a grammar whose features have one definition).
    fn shape_features(tokens: &[Self::Token]) -> Vec<Feature> {
        Self::features(tokens)
    }
    /// The de-mutated text of `s` (anti-degeneration check (b), the witness).
    fn demutate(s: &Subject<Self>) -> String;
    /// The backend assumptions the payload carries by itself.
    fn payload_backends(tokens: &[Self::Token]) -> Vec<Backend>;
    /// The skeleton of a token stream ([`Target::SKELETON_VERSION`]).
    fn skeleton_of(tokens: &[Self::Token]) -> String;
    /// What the payload needs to run; `None` when the grammar does not model it.
    fn trigger(s: &Subject<Self>) -> Option<Trigger> {
        let _ = s;
        None
    }
}

impl Target for Sql {
    const MODULE: &'static str = "sqli";
    const CHANNEL_MUTATOR: &'static str = "s10-channel";
    const SKELETON_VERSION: u32 = crate::skeleton::SKELETON_VERSION;
    const VALUE_NOUN: &'static str = "SQL value";
    const PAYLOAD_ASSUMPTION_NOTE: &'static str = "`multi-statement` for a stacked query";
    const HAS_TRIGGER: bool = false;

    fn unknown_context() -> Self::Context {
        crate::sql_lex::LexContext::Unknown
    }
    fn opaque(text: &str) -> Self::Token {
        crate::sql_lex::Token::new(crate::sql_lex::Kind::Ambiguous, text)
    }
    fn plausible(tokens: &[Self::Token], ctx: Self::Context) -> bool {
        crate::sql_lex::plausible(tokens, ctx)
    }
    fn is_unterminated(t: &Self::Token) -> bool {
        t.kind.is_unterminated()
    }
    fn is_fixed(t: &Self::Token) -> bool {
        matches!(t.kind, crate::sql_lex::Kind::Ambiguous | crate::sql_lex::Kind::StrTail { .. })
    }
    fn relexes(tokens: &[Self::Token], ctx: Self::Context) -> bool {
        crate::shrink::relexes(tokens, ctx)
    }
    fn valid_reduction(orig: &[Self::Token], kept: &[usize], ctx: Self::Context, was_plausible: bool, open: usize)
        -> bool {
        crate::shrink::valid_reduction(orig, kept, ctx, was_plausible, open)
    }
    fn features(tokens: &[Self::Token]) -> Vec<Feature> {
        crate::shrink::features(tokens)
    }
    fn shape_features(tokens: &[Self::Token]) -> Vec<Feature> {
        crate::shrink::shape_features(tokens)
    }
    fn demutate(s: &Subject<Self>) -> String {
        crate::shrink::demutate(s)
    }
    fn payload_backends(tokens: &[Self::Token]) -> Vec<Backend> {
        crate::shrink::payload_backends(tokens)
    }
    fn skeleton_of(tokens: &[Self::Token]) -> String {
        crate::skeleton::skeleton_of(tokens)
    }
}

impl Target for Html {
    const MODULE: &'static str = "xss";
    const CHANNEL_MUTATOR: &'static str = "x7-channel";
    const SKELETON_VERSION: u32 = crate::html_target::XSS_SKELETON_VERSION;
    const VALUE_NOUN: &'static str = "value";
    const PAYLOAD_ASSUMPTION_NOTE: &'static str = "`legacy-browser` for a legacy URL attribute";
    const HAS_TRIGGER: bool = true;

    fn unknown_context() -> Self::Context {
        crate::html_lex::LexContext::Unknown
    }
    fn opaque(text: &str) -> Self::Token {
        crate::html_lex::Token::new(crate::html_lex::Kind::Ambiguous, text)
    }
    fn plausible(tokens: &[Self::Token], ctx: Self::Context) -> bool {
        crate::html_lex::plausible(tokens, ctx)
    }
    fn is_unterminated(t: &Self::Token) -> bool {
        t.kind.is_unterminated()
    }
    fn is_fixed(t: &Self::Token) -> bool {
        matches!(t.kind, crate::html_lex::Kind::Ambiguous | crate::html_lex::Kind::AttrValueTail { .. })
    }
    fn relexes(tokens: &[Self::Token], ctx: Self::Context) -> bool {
        crate::html_target::relexes(tokens, ctx)
    }
    fn valid_reduction(orig: &[Self::Token], kept: &[usize], ctx: Self::Context, was_plausible: bool, open: usize)
        -> bool {
        crate::html_target::valid_reduction(orig, kept, ctx, was_plausible, open)
    }
    fn features(tokens: &[Self::Token]) -> Vec<Feature> {
        crate::html_target::features(tokens)
    }
    fn demutate(s: &Subject<Self>) -> String {
        crate::html_target::demutate(s)
    }
    fn payload_backends(tokens: &[Self::Token]) -> Vec<Backend> {
        crate::html_target::payload_backends(tokens)
    }
    fn skeleton_of(tokens: &[Self::Token]) -> String {
        crate::html_target::skeleton_of(tokens)
    }
    fn trigger(s: &Subject<Self>) -> Option<Trigger> {
        Some(crate::html_target::trigger(s))
    }
}
