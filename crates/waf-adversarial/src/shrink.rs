// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Two-pass shrinking of a hit (plan §2.6), so a finding is a readable payload ready for
//! the corpus:
//!
//! 1. **chain** — ddmin over the mutation chain: the smallest subset of its mutations
//!    that, applied to the seed in order, still gives an acceptable candidate;
//! 2. **tokens** — ddmin over the tokens of that result: the smallest set of tokens to
//!    keep, under the same acceptance.
//!
//! **Acceptance** of a reduced candidate (everything must hold):
//! - **class**: at least as severe as the hit's (B0 > B1-incidental > B1: a B0 stays a
//!   B0) on the same oracle (same PL), on the SAME channel, with the same out-of-scope
//!   flag, and still `PREFILTER_UNSOUND` if the hit was;
//! - **valid token stream** (token pass): the kept tokens re-lex to exactly themselves
//!   in the subject's context (nothing merges, no quoted region or comment opens or
//!   closes differently), no two word-like tokens that were apart become adjacent
//!   (`1 UNION` must not become `1UNION`), no new unterminated region, the same unpaired
//!   parentheses as before (only whole pairs may go: the `)` closing the application's
//!   `(` and the `(` left for it to close stay), and a payload that was a plausible
//!   injection for its context ([`plausible`]) stays one;
//! - **anti-degeneration** (see below).
//!
//! **Anti-degeneration invariant.** Removing tokens can remove the attack itself:
//! `1 UNION#\nSELECT …` reduced to `1` is "B0" only because nothing is left to detect.
//! Two checks, both on by default ([`ShrinkConfig::anti_degeneration`]):
//! - (a) **attack features**: every [`Feature`] the hit's token stream has (a set
//!   operation `UNION … SELECT`, a literal predicate after `OR` / `||` / `XOR` — the
//!   tautology —, the same after `AND`, a time function, an error-based function such as
//!   D-1's `extractvalue(`, a stacked statement) must still be present in the candidate,
//!   by MEANING ([`features`]): a tautology that S4's evaluator finds true, a set
//!   operation with a projection, a call with its arguments (FIX-9 D-5: `INTERSECT
//!   select()` and `OR NOT NULL` kept the shape and lost the attack).
//!   A hit with NO feature has nothing that could prove the candidate is still an attack:
//!   its token pass is skipped (only its chain is shrunk, and every chain subset is a
//!   mutation of the whole seed);
//! - (b) **witness**: the de-mutated form of the candidate ([`demutate`]: every separator
//!   run between two code tokens back to one space, versioned comments unwrapped, keywords
//!   upper-cased — undoing S1 / S6 / S7) must be BLOCKED by the oracle. It applies when
//!   the HIT's own de-mutated form is blocked, i.e. when the bypass is an evasion of
//!   separators / case: then the candidate must still be "the blocked attack, evaded",
//!   not a payload that is clean on its own. When the hit's de-mutated form is not
//!   blocked (S2 / S3 / S4 forms, which [`demutate`] does not undo) the witness says
//!   nothing and only (a) applies.
//!
//! The bite (`tests/shrink.rs`): with the invariant off, the same shrinker reduces G-1 to
//! a lone token.
//!
//! **Budget and determinism.** Shrinking evaluates through the search's cache
//! ([`Cache`]: a probe already evaluated is free) and counts its own evaluations
//! ([`Shrunk::evaluations`], at most [`ShrinkConfig::budget`]; once spent, unevaluated
//! candidates are refused). ddmin's order is fixed, so the result is a function of the
//! hit and the oracle.
//!
//! **Indices.** Removing an earlier mutation can shift the points of later ones, so a
//! subset is never applied by the recorded indices: each step is re-identified as the
//! `k`-th point of the SAME form (its ordinal among the points of that form when the
//! search applied it), and a subset where that point no longer exists is refused. The
//! minimal chain is then RE-EXECUTED and its real points recorded, with a PRNG state
//! under which [`mutate`] picks exactly that point ([`state_for`]); the result is checked
//! with [`replay_chain`], the function `--replay` uses.

use std::collections::BTreeSet;

use crate::mutator::sqli::predicate_truth;
use crate::mutator::{mutate, Backend, Mutator, Point, Sql, Subject};
use crate::oracle::{Decision, Eval, Oracle};
use crate::outcome_class::{Class, Outcome};
use crate::prng::Xoshiro256StarStar;
use crate::probe::{Channel, Probe};
use crate::search::{cache_key, Cache, Hit, Step};
use crate::sql_lex::{lex, lex_auto, plausible, render, Kind, LexContext, Token};
use crate::target::{SetupState, Target};

/// Shrinking parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShrinkConfig {
    /// Oracle evaluations per hit (cache misses only); 0 = no shrinking in `search::run`.
    pub budget: u64,
    /// The anti-degeneration invariant (attack features + witness). Off only to show,
    /// in a test, what it prevents.
    pub anti_degeneration: bool,
    /// The trigger-setup guard (PR-6b, grammars with a [`Target::trigger`]): a hit whose
    /// setup is [`SetupState::Complete`] must stay complete (shrinking must not drop the
    /// `autofocus` an `onfocusin` needs). Off only to show, in a test, what it prevents.
    /// No effect on SQLi (no trigger).
    pub keep_setup: bool,
    /// The attack features of check (a) by MEANING ([`Target::features`]: a tautology must be
    /// true, a set operation needs a projection, …) rather than by shape only
    /// ([`Target::shape_features`], the check before FIX-9 D-5). Off only to show, in a test,
    /// what it prevents. No effect on XSS (its features have one definition).
    pub semantic_features: bool,
}

impl Default for ShrinkConfig {
    /// 2 000 evaluations per hit, invariant, setup guard and semantic features on.
    fn default() -> Self {
        ShrinkConfig { budget: 2_000, anti_degeneration: true, keep_setup: true, semantic_features: true }
    }
}

/// An attack feature of a token stream (anti-degeneration check (a)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    /// `UNION` / `INTERSECT` / `EXCEPT` followed (past `(`, `ALL`, `DISTINCT`) by
    /// `SELECT` / `VALUES` / `TABLE`.
    SetOperation,
    /// `OR` / `||` / `XOR` followed by a literal predicate: `lit op lit` (`=`, `<`, `<>`,
    /// `LIKE`, `REGEXP`, …), `lit BETWEEN lit AND lit`, `lit IN (lit…)`, `lit IS [NOT]
    /// NULL`, `NOT lit`, `TRUE` (parentheses around operands allowed).
    Tautology,
    /// The same predicate after `AND` / `&&` (boolean-based probes).
    BooleanAnd,
    /// `SLEEP(` / `BENCHMARK(` / `PG_SLEEP(`, or `WAITFOR`.
    TimeFunction,
    /// `EXTRACTVALUE(` / `UPDATEXML(` (error-based exfiltration, DVWA D-1).
    ErrorFunction,
    /// `;` followed by a statement keyword (`SELECT`, `DROP`, `INSERT`, `EXEC`, …).
    StackedQuery,
    // ── XSS (PR-6b, `crate::html_target::features`); declared after the SQL ones so
    // the SQL features' order and labels are unchanged.
    /// An event-handler attribute (`on…=`) whose JavaScript body holds a call, an
    /// assignment or a known sink.
    HandlerCode,
    /// A `<script>` element with non-blank content.
    ScriptElement,
    /// A `javascript:` / `vbscript:` URL as the value of an attribute, or as the whole
    /// value in a `url` context.
    ScriptUrl,
    /// `<animate>` / `<set>` whose `values` / `to` / `from` is a `javascript:` URL.
    AnimationUrl,
}

impl Feature {
    pub fn label(self) -> &'static str {
        match self {
            Feature::SetOperation => "set-operation",
            Feature::Tautology => "tautology",
            Feature::BooleanAnd => "boolean-and",
            Feature::TimeFunction => "time-function",
            Feature::ErrorFunction => "error-function",
            Feature::StackedQuery => "stacked-query",
            Feature::HandlerCode => "handler-code",
            Feature::ScriptElement => "script-element",
            Feature::ScriptUrl => "script-url",
            Feature::AnimationUrl => "animation-url",
        }
    }
}

const COMPARISONS: &[&str] = &["=", "<", ">", "<=", ">=", "<>", "!=", "<=>"];
const STACKED_KEYWORDS: &[&str] =
    &["SELECT", "DROP", "INSERT", "UPDATE", "DELETE", "EXEC", "EXECUTE", "TRUNCATE", "CALL", "SET", "WAITFOR"];
const STACKED_WORDS: &[&str] = &["declare", "create", "alter", "shutdown"];
/// Time functions and the arguments a call needs to delay (`SLEEP(n)`, `PG_SLEEP(n)`,
/// `BENCHMARK(count, expr)`).
const TIME_FUNCTIONS: &[(&str, usize)] = &[("sleep", 1), ("pg_sleep", 1), ("benchmark", 2)];
/// Error-based functions and their arity (`EXTRACTVALUE(xml, xpath)`,
/// `UPDATEXML(xml, xpath, new)`): a call with fewer arguments is a syntax error, not an
/// error-based extraction.
const ERROR_FUNCTIONS: &[(&str, usize)] = &[("extractvalue", 2), ("updatexml", 3)];

fn is_literal(t: &Token) -> bool {
    matches!(t.kind, Kind::Number | Kind::Str { .. }) || t.is_kw("TRUE") || t.is_kw("FALSE") || t.is_kw("NULL")
}

fn skip(c: &[&Token], mut i: usize, kind: Kind) -> usize {
    while i < c.len() && c[i].kind == kind {
        i += 1;
    }
    i
}

/// A literal operand at `i` (parentheses around it allowed): the index of the literal and
/// the index after the operand.
fn operand(c: &[&Token], i: usize) -> Option<(usize, usize)> {
    let j = skip(c, i, Kind::LParen);
    (j < c.len() && is_literal(c[j])).then(|| (j, skip(c, j + 1, Kind::RParen)))
}

/// A literal predicate parsed at `i` (see [`Feature::Tautology`]): where it ends, and its
/// constant core, the tokens S4's evaluator reads ([`predicate_truth`]): the parentheses
/// around an operand dropped, those of an `IN (…)` list kept.
struct LiteralPredicate<'t> {
    end: usize,
    core: Vec<&'t Token>,
}

/// The literal predicate starting at `i`, by SHAPE ([`shape_features`] stops here).
fn literal_predicate<'t>(c: &[&'t Token], i: usize) -> Option<LiteralPredicate<'t>> {
    let j = skip(c, i, Kind::LParen);
    match c.get(j) {
        Some(t) if t.is_kw("TRUE") => return Some(LiteralPredicate { end: skip(c, j + 1, Kind::RParen), core: vec![c[j]] }),
        Some(t) if t.is_kw("NOT") => {
            let (lit, end) = operand(c, j + 1)?;
            return Some(LiteralPredicate { end, core: vec![c[j], c[lit]] });
        }
        _ => {}
    }
    let (left, k) = operand(c, i)?;
    let negated = c.get(k).is_some_and(|t| t.is_kw("NOT"));
    let k = if negated { k + 1 } else { k };
    let op = c.get(k)?;
    let mut core = vec![c[left]];
    if negated {
        core.push(c[k - 1]);
    }
    if (op.kind == Kind::Operator && COMPARISONS.contains(&op.text.as_str()))
        || op.is_kw("LIKE")
        || op.is_kw("REGEXP")
        || op.is_kw("RLIKE")
    {
        let (right, end) = operand(c, k + 1)?;
        core.extend([op, c[right]]);
        return Some(LiteralPredicate { end, core });
    }
    if op.is_kw("IS") {
        let m = if c.get(k + 1).is_some_and(|t| t.is_kw("NOT")) { k + 2 } else { k + 1 };
        let t = c.get(m).filter(|t| t.is_kw("NULL") || t.is_kw("TRUE") || t.is_kw("FALSE"))?;
        core.extend(c[k..m].iter().copied());
        core.push(t);
        return Some(LiteralPredicate { end: skip(c, m + 1, Kind::RParen), core });
    }
    if op.is_kw("BETWEEN") {
        let (lo, m) = operand(c, k + 1)?;
        let and = c.get(m).filter(|t| t.is_kw("AND"))?;
        let (hi, end) = operand(c, m + 1)?;
        core.extend([op, c[lo], and, c[hi]]);
        return Some(LiteralPredicate { end, core });
    }
    if op.is_kw("IN") && c.get(k + 1).is_some_and(|t| t.kind == Kind::LParen) {
        operand(c, k + 2)?;
        // The whole list, for the evaluator: `( lit , lit … )`.
        core.extend([op, c[k + 1]]);
        let mut m = k + 2;
        while let Some(t) = c.get(m) {
            core.push(t);
            m += 1;
            if t.kind == Kind::RParen {
                break;
            }
        }
        return Some(LiteralPredicate { end: skip(c, m, Kind::RParen), core });
    }
    None
}

/// The predicate at `i` and the conjuncts `AND` / `&&` binds to it (`OR 1=1 AND 1=2` is
/// `OR (1=1 AND 1=2)`): `Some(truth)` when every conjunct is a literal predicate whose value
/// [`predicate_truth`] establishes, `None` otherwise. `OR NOT 0 AND 1=1` stays true.
fn conjunction_truth(c: &[&Token], i: usize) -> Option<bool> {
    let p = literal_predicate(c, i)?;
    let mut truth = predicate_truth(&p.core)?;
    let mut end = p.end;
    while c.get(end).is_some_and(|t| t.is_kw("AND") || (t.kind == Kind::Operator && t.text == "&&")) {
        let q = literal_predicate(c, end + 1)?;
        truth &= predicate_truth(&q.core)?;
        end = q.end;
    }
    Some(truth)
}

// ── a lenient reader of SQL expressions (the shapes a shrunk payload can leave) ──────────

/// Keywords that end a projection and start a clause; each needs something after it.
const CLAUSE_KEYWORDS: &[&str] = &["FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "INTO", "BY"];

/// A connector between two terms of an expression: a binary operator (any operator but the
/// unary-only `!` / `~`), or `AND` / `OR` / `XOR` / `LIKE` / `REGEXP` / `RLIKE` / `IS` / `NOT`
/// / `IN` / `BETWEEN`. Inside a call's parentheses also any other keyword or a name
/// (`CAST(x AS CHAR)`, `CONVERT(x USING utf8)`, `SUBSTRING(x FROM 1)`).
fn connector(t: &Token, in_call: bool) -> bool {
    match t.kind {
        Kind::Operator => !matches!(t.text.as_str(), "!" | "~"),
        Kind::Keyword if in_call => true,
        Kind::Keyword => ["AND", "OR", "XOR", "LIKE", "REGEXP", "RLIKE", "IS", "NOT", "IN", "BETWEEN"].iter().any(|k| t.is_kw(k)),
        Kind::Ident => in_call,
        _ => false,
    }
}

/// An expression at `i`: terms joined by connectors. The index after it, or `None` when it
/// is not one. Lenient on purpose (it accepts more than SQL does), but never accepts what a
/// deletion leaves behind: a literal called as a function (`null()`), an empty item
/// (`null,()`, `f(1,)`), empty parentheses that are not a call (`SELECT()`), a dangling
/// operator.
fn expression(c: &[&Token], i: usize, in_call: bool) -> Option<usize> {
    let mut k = term(c, i, in_call)?;
    loop {
        if c.get(k).is_some_and(|t| t.kind == Kind::Ambiguous) {
            k += 1;
            continue;
        }
        let mut m = k;
        while c.get(m).is_some_and(|t| connector(t, in_call)) {
            m += 1;
        }
        if m == k {
            return Some(k);
        }
        k = term(c, m, in_call)?;
    }
}

/// One term at `i`: a literal, a name or a call, `*`, a parenthesised list or subquery, a
/// unary operator or `NOT` before a term, `CASE … END`, `EXISTS (…)`, `ROW(…)`, an ambiguous
/// region (an unknown context: it may be anything).
fn term(c: &[&Token], i: usize, in_call: bool) -> Option<usize> {
    let t = c.get(i)?;
    let called = c.get(i + 1).is_some_and(|n| n.kind == Kind::LParen);
    match t.kind {
        Kind::Number | Kind::Str { .. } => (!called).then_some(i + 1),
        Kind::Ambiguous => Some(i + 1),
        Kind::Ident | Kind::QuotedIdent { .. } => if called { call(c, i + 1).map(|(end, _)| end) } else { Some(i + 1) },
        Kind::Operator if t.text == "*" => (!called).then_some(i + 1),
        Kind::Operator if matches!(t.text.as_str(), "-" | "+" | "~" | "!") => term(c, i + 1, in_call),
        Kind::LParen if c.get(i + 1).is_some_and(|n| n.is_kw("SELECT")) => {
            let end = query(c, i + 2)?;
            close(c, end)
        }
        Kind::LParen => {
            let mut k = expression(c, i + 1, in_call)?;
            while c.get(k).is_some_and(|n| n.kind == Kind::Comma) {
                k = expression(c, k + 1, in_call)?;
            }
            close(c, k)
        }
        Kind::Keyword if ["NULL", "TRUE", "FALSE"].iter().any(|k| t.is_kw(k)) => (!called).then_some(i + 1),
        Kind::Keyword if t.is_kw("NOT") => term(c, i + 1, in_call),
        Kind::Keyword if t.is_kw("EXISTS") && called => term(c, i + 1, in_call),
        Kind::Keyword if t.is_kw("ROW") && called => call(c, i + 1).filter(|&(_, n)| n > 0).map(|(end, _)| end),
        Kind::Keyword if (t.is_kw("DISTINCT") || t.is_kw("ALL")) && in_call => term(c, i + 1, in_call),
        Kind::Keyword if t.is_kw("CASE") => {
            let mut depth = 0usize;
            for (k, n) in c.iter().enumerate().skip(i + 1) {
                if n.is_kw("CASE") {
                    depth += 1;
                } else if n.is_kw("END") {
                    if depth == 0 {
                        return (k > i + 1).then_some(k + 1);
                    }
                    depth -= 1;
                }
            }
            None
        }
        _ => None,
    }
}

/// The `)` expected at `k`: the index after it, or `k` itself at the end of the stream (the
/// application may close it).
fn close(c: &[&Token], k: usize) -> Option<usize> {
    match c.get(k) {
        Some(t) if t.kind == Kind::RParen => Some(k + 1),
        None => Some(k),
        _ => None,
    }
}

/// The call whose `(` is at `open`: the index after its `)` and its number of arguments
/// (`version()` has 0); `None` when an argument is not an expression (`f(1,)`, `f(,1)`).
fn call(c: &[&Token], open: usize) -> Option<(usize, usize)> {
    if c.get(open + 1).is_some_and(|t| t.kind == Kind::RParen) {
        return Some((open + 2, 0));
    }
    let mut k = expression(c, open + 1, true)?;
    let mut args = 1;
    while c.get(k).is_some_and(|t| t.kind == Kind::Comma) {
        k = expression(c, k + 1, true)?;
        args += 1;
    }
    Some((close(c, k)?, args))
}

/// The query after `SELECT` (at `i`): a non-empty projection of expressions (each with an
/// optional alias), then nothing, `)`, `;` or a keyword; a clause keyword (`FROM`, `WHERE`,
/// …) must not dangle, and `FROM` needs a source. The index after the projection.
/// `SELECT()`, a bare `SELECT`, `SELECT null,()` and `SELECT 1 FROM` are not a query.
fn query(c: &[&Token], i: usize) -> Option<usize> {
    let mut k = if c.get(i).is_some_and(|t| t.is_kw("ALL") || t.is_kw("DISTINCT")) { i + 1 } else { i };
    loop {
        k = expression(c, k, false)?;
        if c.get(k).is_some_and(|t| t.is_kw("AS")) {
            k += 1;
            c.get(k).filter(|t| matches!(t.kind, Kind::Ident | Kind::QuotedIdent { .. } | Kind::Str { .. }))?;
            k += 1;
        } else if c.get(k).is_some_and(|t| matches!(t.kind, Kind::Ident | Kind::QuotedIdent { .. })) {
            k += 1;
        }
        if !c.get(k).is_some_and(|t| t.kind == Kind::Comma) {
            break;
        }
        k += 1;
    }
    match c.get(k) {
        None => return Some(k),
        Some(t) if matches!(t.kind, Kind::RParen | Kind::Semicolon | Kind::Keyword) => {}
        Some(_) => return None,
    }
    // The clauses after it, up to the end of this query: none may dangle.
    let mut depth = 0usize;
    for (m, t) in c.iter().enumerate().skip(k) {
        match t.kind {
            Kind::LParen => depth += 1,
            Kind::RParen if depth == 0 => break,
            Kind::RParen => depth -= 1,
            Kind::Semicolon if depth == 0 => break,
            Kind::Keyword if depth == 0 && CLAUSE_KEYWORDS.iter().any(|w| t.is_kw(w)) => {
                let next = c.get(m + 1);
                let ok = if t.is_kw("FROM") {
                    next.is_some_and(|n| matches!(n.kind, Kind::Ident | Kind::QuotedIdent { .. } | Kind::LParen | Kind::Ambiguous))
                } else {
                    next.is_some_and(|n| !matches!(n.kind, Kind::RParen | Kind::Semicolon))
                };
                if !ok {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(k)
}

/// What the set operation's second query needs at `i` (the keyword after the operator):
/// `SELECT` and a query ([`query`]), `VALUES (…)` / `VALUES ROW(…)` with an expression,
/// `TABLE` and a name.
fn set_operand(c: &[&Token], i: usize) -> bool {
    let Some(t) = c.get(i) else { return false };
    if t.is_kw("SELECT") {
        return query(c, i + 1).is_some();
    }
    if t.is_kw("VALUES") {
        return term(c, i + 1, false).is_some()
            && (c.get(i + 1).is_some_and(|n| n.kind == Kind::LParen) || c.get(i + 1).is_some_and(|n| n.is_kw("ROW")));
    }
    t.is_kw("TABLE") && c.get(i + 1).is_some_and(|n| matches!(n.kind, Kind::Ident | Kind::QuotedIdent { .. }))
}

/// The arguments of the call whose `(` is at `open` ([`call`]).
fn call_arguments(c: &[&Token], open: usize) -> Option<usize> {
    call(c, open).map(|(_, n)| n)
}

/// A call of one of `functions` at `i` with at least the arguments it needs.
fn call_of(c: &[&Token], i: usize, functions: &[(&str, usize)]) -> bool {
    let t = c[i];
    let Some(&(_, arity)) = functions.iter().find(|(n, _)| t.kind == Kind::Ident && t.text.eq_ignore_ascii_case(n))
    else {
        return false;
    };
    c.get(i + 1).is_some_and(|n| n.kind == Kind::LParen) && call_arguments(c, i + 1).is_some_and(|n| n >= arity)
}

/// `WAITFOR DELAY '…'` / `WAITFOR TIME '…'` at `i`.
fn waitfor(c: &[&Token], i: usize) -> bool {
    c[i].is_kw("WAITFOR")
        && c.get(i + 1).is_some_and(|n| n.kind == Kind::Ident && ["delay", "time"].iter().any(|w| n.text.eq_ignore_ascii_case(w)))
        && c.get(i + 2).is_some_and(|n| matches!(n.kind, Kind::Str { .. }))
}

/// The statement stacked after the `;` at `i` is one: `SELECT` and a projection, `WAITFOR`
/// and its delay, `SHUTDOWN` alone, any other statement keyword and an object name before
/// the statement ends (`DROP TABLE users`, `EXEC xp_cmdshell …`, `SET @a=…`; not `DROP TABLE`).
fn stacked_statement(c: &[&Token], i: usize) -> bool {
    let word = |t: &Token, w: &str| t.kind == Kind::Ident && t.text.eq_ignore_ascii_case(w);
    let Some(t) = c.get(i + 1) else { return false };
    if t.is_kw("SELECT") {
        return query(c, i + 2).is_some();
    }
    if t.is_kw("WAITFOR") {
        return waitfor(c, i + 1);
    }
    if word(t, "shutdown") {
        return true;
    }
    if !(STACKED_KEYWORDS.iter().any(|k| t.is_kw(k)) || STACKED_WORDS.iter().any(|w| word(t, w))) {
        return false;
    }
    c[i + 2..]
        .iter()
        .take_while(|n| n.kind == Kind::Keyword || matches!(n.kind, Kind::Ident | Kind::QuotedIdent { .. }))
        .any(|n| matches!(n.kind, Kind::Ident | Kind::QuotedIdent { .. }))
}

fn is_or_operator(t: &Token) -> bool {
    t.is_kw("OR") || t.is_kw("XOR") || (t.kind == Kind::Operator && t.text == "||")
}

fn is_and_operator(t: &Token) -> bool {
    t.is_kw("AND") || (t.kind == Kind::Operator && t.text == "&&")
}

/// The attack features of a token stream (sorted, deduplicated), by MEANING: each one
/// needs what makes it an attack, not only its keyword (FIX-9 D-5: the shrinker had
/// reduced `… INTERSECT select null,version()` to `… INTERSECT select()` and `… or 1 IS NOT
/// NULL` to `… or NOT NULL`, which kept the shape of a feature and lost its meaning):
/// - [`Feature::SetOperation`]: the set operator's second query is one ([`set_operand`]):
///   `SELECT` with at least one expression, `VALUES (` + an expression, `TABLE` + a name;
/// - [`Feature::Tautology`]: the literal predicate after `OR` / `||` / `XOR` is TRUE
///   according to S4's own evaluator ([`predicate_truth`]), together with the conjuncts
///   `AND` binds to it; when the evaluator does not establish it, there is no tautology
///   (`OR NOT NULL` is NULL, `OR 1 REGEXP 1` is not evaluated);
/// - [`Feature::BooleanAnd`]: the literal predicate after `AND` / `&&` has a value the
///   evaluator establishes, true or false (a boolean probe needs both);
/// - [`Feature::TimeFunction`]: `SLEEP(n)` / `PG_SLEEP(n)` / `BENCHMARK(n, e)` with their
///   arguments, or `WAITFOR DELAY|TIME '…'`;
/// - [`Feature::ErrorFunction`]: `EXTRACTVALUE` / `UPDATEXML` with their arity;
/// - [`Feature::StackedQuery`]: `;` then a statement that is one ([`stacked_statement`]).
///
/// [`shape_features`] is the previous, shape-only check (kept for the test that shows what
/// this one prevents).
pub fn features(tokens: &[Token]) -> Vec<Feature> {
    let c: Vec<&Token> = tokens.iter().filter(|t| !t.kind.is_separator()).collect();
    let mut out = BTreeSet::new();
    for (i, t) in c.iter().enumerate() {
        if t.is_kw("UNION") || t.is_kw("INTERSECT") || t.is_kw("EXCEPT") {
            let mut j = i + 1;
            while c.get(j).is_some_and(|n| n.kind == Kind::LParen || n.is_kw("ALL") || n.is_kw("DISTINCT")) {
                j += 1;
            }
            if set_operand(&c, j) {
                out.insert(Feature::SetOperation);
            }
        }
        if is_or_operator(t) && conjunction_truth(&c, i + 1) == Some(true) {
            out.insert(Feature::Tautology);
        }
        if is_and_operator(t) && literal_predicate(&c, i + 1).is_some_and(|p| predicate_truth(&p.core).is_some()) {
            out.insert(Feature::BooleanAnd);
        }
        if call_of(&c, i, TIME_FUNCTIONS) || waitfor(&c, i) {
            out.insert(Feature::TimeFunction);
        }
        if call_of(&c, i, ERROR_FUNCTIONS) {
            out.insert(Feature::ErrorFunction);
        }
        if t.kind == Kind::Semicolon && stacked_statement(&c, i) {
            out.insert(Feature::StackedQuery);
        }
    }
    out.into_iter().collect()
}

/// The attack features by SHAPE only: the check [`features`] replaced (FIX-9 D-5). A
/// keyword and the outline of what follows it are enough here (`INTERSECT select()`, `OR NOT
/// NULL`). Used only through [`ShrinkConfig::semantic_features`] `= false`, to show in a test
/// what the semantic check prevents.
pub fn shape_features(tokens: &[Token]) -> Vec<Feature> {
    let c: Vec<&Token> = tokens.iter().filter(|t| !t.kind.is_separator()).collect();
    let mut out = BTreeSet::new();
    let word = |t: &Token, names: &[&str]| t.kind == Kind::Ident && names.iter().any(|n| t.text.eq_ignore_ascii_case(n));
    for (i, t) in c.iter().enumerate() {
        let next_is_call = c.get(i + 1).is_some_and(|n| n.kind == Kind::LParen);
        if t.is_kw("UNION") || t.is_kw("INTERSECT") || t.is_kw("EXCEPT") {
            let mut j = i + 1;
            while c.get(j).is_some_and(|n| n.kind == Kind::LParen || n.is_kw("ALL") || n.is_kw("DISTINCT")) {
                j += 1;
            }
            if c.get(j).is_some_and(|n| n.is_kw("SELECT") || n.is_kw("VALUES") || n.is_kw("TABLE")) {
                out.insert(Feature::SetOperation);
            }
        }
        if is_or_operator(t) && literal_predicate(&c, i + 1).is_some() {
            out.insert(Feature::Tautology);
        }
        if is_and_operator(t) && literal_predicate(&c, i + 1).is_some() {
            out.insert(Feature::BooleanAnd);
        }
        if (word(t, &["sleep", "benchmark", "pg_sleep"]) && next_is_call) || t.is_kw("WAITFOR") {
            out.insert(Feature::TimeFunction);
        }
        if word(t, &["extractvalue", "updatexml"]) && next_is_call {
            out.insert(Feature::ErrorFunction);
        }
        if t.kind == Kind::Semicolon
            && c.get(i + 1).is_some_and(|n| STACKED_KEYWORDS.iter().any(|k| n.is_kw(k)) || word(n, STACKED_WORDS))
        {
            out.insert(Feature::StackedQuery);
        }
    }
    out.into_iter().collect()
}

/// The backend assumptions a payload carries by ITSELF, whatever chain produced it:
/// [`Backend::MultiStatement`] when its token stream has [`Feature::StackedQuery`] (a
/// stacked query only runs where the driver executes several statements per call).
/// Applied to the MINIMIZED payload ([`Shrunk::subject`]) when a finding is built
/// ([`crate::finding::backends`]); no mutator sets it.
pub fn payload_backends(tokens: &[Token]) -> Vec<Backend> {
    if features(tokens).contains(&Feature::StackedQuery) {
        vec![Backend::MultiStatement]
    } else {
        Vec::new()
    }
}

/// The de-mutated text of `s` (anti-degeneration check (b)): every run of separators
/// strictly between two code tokens becomes one space (a MySQL versioned comment
/// `/*!50000UNION*/` gives back its code, ` UNION `), keywords are upper-cased. Leading
/// and trailing separators (a final `-- -`) are kept: they are the injection's framing,
/// not an evasion.
pub fn demutate(s: &Subject) -> String {
    let t = &s.tokens;
    let first = t.iter().position(|x| !x.kind.is_separator());
    let last = t.iter().rposition(|x| !x.kind.is_separator());
    let mut out = String::new();
    let mut i = 0;
    while i < t.len() {
        let inner = matches!((first, last), (Some(f), Some(l)) if i > f && i < l);
        if t[i].kind.is_separator() && inner {
            let mut code = String::new();
            while i < t.len() && t[i].kind.is_separator() {
                if let Some(body) = versioned_body(&t[i]) {
                    code.push_str(body.trim());
                    code.push(' ');
                }
                i += 1;
            }
            out.push(' ');
            out.push_str(&code);
            continue;
        }
        if t[i].kind == Kind::Keyword {
            out.push_str(&t[i].text.to_ascii_uppercase());
        } else {
            out.push_str(&t[i].text);
        }
        i += 1;
    }
    out
}

/// The code inside a closed MySQL versioned comment (`/*!50000UNION*/` → `UNION`).
fn versioned_body(t: &Token) -> Option<&str> {
    if t.kind != (Kind::BlockComment { closed: true }) {
        return None;
    }
    let inner = t.text.strip_prefix("/*!")?.strip_suffix("*/")?;
    Some(inner.trim_start_matches(|c: char| c.is_ascii_digit()))
}

/// A hit after shrinking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shrunk<L: Target = Sql> {
    /// The hit as the search found it.
    pub hit: Hit,
    /// The minimal chain, re-executed: every step replays with [`replay_chain`].
    pub chain: Vec<Step>,
    /// The seed with `chain` applied.
    pub chain_subject: Subject<L>,
    /// Indices of the tokens of `chain_subject` removed by the token pass (ascending).
    pub deletions: Vec<usize>,
    /// The minimized subject (`chain_subject` minus `deletions`).
    pub subject: Subject<L>,
    pub outcome: Outcome,
    pub score: u32,
    pub rules: Vec<String>,
    /// Oracle evaluations spent shrinking (separate counter, cache misses only).
    pub evaluations: u64,
    /// The attack features the invariant preserved (empty: token pass skipped).
    pub features: Vec<Feature>,
    /// The witness check (b) was enforced.
    pub witness: bool,
    /// The token pass ran.
    pub token_pass: bool,
}

impl<L: Target> Shrunk<L> {
    pub fn probe(&self) -> Probe {
        self.subject.to_probe()
    }
}

/// B0 (3) > B1-incidental (2) > B1 (1) > BLOCKED (0).
fn severity(c: Class) -> u8 {
    match c {
        Class::B0 => 3,
        Class::B1Incidental => 2,
        Class::B1 => 1,
        Class::Blocked => 0,
    }
}

struct Judge<'a, L: Target> {
    oracle: &'a dyn Oracle,
    module: &'a str,
    cache: &'a mut Cache,
    budget: u64,
    evaluations: u64,
    severity: u8,
    channel: Channel,
    out_of_scope: bool,
    prefilter_unsound: bool,
    anti: bool,
    /// [`Target::features`] or [`Target::shape_features`] ([`ShrinkConfig::semantic_features`]).
    feature_set: fn(&[L::Token]) -> Vec<Feature>,
    required: Vec<Feature>,
    witness: bool,
    /// The hit's trigger setup was complete and must stay so ([`ShrinkConfig::keep_setup`]).
    keep_complete_setup: bool,
    _lang: std::marker::PhantomData<L>,
}

impl<L: Target> Judge<'_, L> {
    /// Cached evaluation; `None` when it would need an evaluation past the budget.
    fn eval(&mut self, p: &Probe) -> Option<Eval> {
        let key = cache_key(p);
        if let Some(e) = self.cache.get(&key) {
            return Some(e.clone());
        }
        if self.evaluations >= self.budget {
            return None;
        }
        self.evaluations += 1;
        let e = self.oracle.eval(p);
        self.cache.insert(key, e.clone());
        Some(e)
    }

    /// Cached evaluation regardless of the budget (the final result is always scored).
    fn eval_always(&mut self, p: &Probe) -> Eval {
        let key = cache_key(p);
        if let Some(e) = self.cache.get(&key) {
            return e.clone();
        }
        self.evaluations += 1;
        let e = self.oracle.eval(p);
        self.cache.insert(key, e.clone());
        e
    }

    fn accept(&mut self, s: &Subject<L>) -> bool {
        let probe = s.to_probe();
        if probe.channel != self.channel {
            return false;
        }
        // The transport guard: a reduction its channel cannot carry intact (a deletion that
        // leaves a leading space in a cookie, a chain subset that keeps a line break in a
        // header) is not a request the server would receive.
        if crate::transport::untransportable(&probe.channel, &probe.payload).is_some() {
            return false;
        }
        if self.anti && !self.required.is_empty() {
            let have = (self.feature_set)(&s.tokens);
            if !self.required.iter().all(|f| have.contains(f)) {
                return false;
            }
        }
        if self.keep_complete_setup && L::trigger(s).is_none_or(|t| t.setup != SetupState::Complete) {
            return false;
        }
        let Some(e) = self.eval(&probe) else { return false };
        let o = Outcome::of(&probe, &e, self.module);
        if severity(o.class) < self.severity
            || o.out_of_scope != self.out_of_scope
            || (self.prefilter_unsound && !o.prefilter_unsound)
        {
            return false;
        }
        if self.witness {
            let w = Probe::new(probe.channel.clone(), L::demutate(s));
            if w == probe {
                return false;
            }
            match self.eval(&w) {
                Some(we) if we.verdict != Decision::Allow => {}
                _ => return false,
            }
        }
        true
    }
}

fn find<'m, L: Target>(mutators: &'m [Box<dyn Mutator<L>>], id: &str) -> Option<&'m dyn Mutator<L>> {
    mutators.iter().map(|m| m.as_ref()).find(|m| m.id() == id)
}

/// Apply the chain steps `subset` (indices into `chain`) to `start`, re-identifying each
/// step as the `ordinals[i]`-th point of its form. `None` when a point is gone.
fn apply_subset<L: Target>(
    start: &Subject<L>,
    chain: &[Step],
    ordinals: &[usize],
    subset: &[usize],
    mutators: &[Box<dyn Mutator<L>>],
) -> Option<(Subject<L>, Vec<Step>)> {
    let mut s = start.clone();
    let mut steps = Vec::with_capacity(subset.len());
    for &i in subset {
        let step = chain[i];
        let m = find(mutators, step.mutator)?;
        let points = m.points(&s);
        let index = points.iter().enumerate().filter(|(_, p)| p.form == step.form).nth(ordinals[i])?.0;
        let p = points[index];
        steps.push(Step {
            mutator: step.mutator,
            form: p.form,
            backend: p.backend,
            semantics: p.semantics,
            rng_state: step.rng_state,
            index,
            of: points.len(),
            at: p.at,
        });
        s = m.apply(&s, &p);
    }
    Some((s, steps))
}

/// A PRNG state, searched forward from `from` one output at a time, under which
/// `below(of)` returns `index` — so [`mutate`] replays the chosen point exactly. `from`
/// itself when the step kept its point (the search's own state).
pub fn state_for(from: [u64; 4], index: usize, of: usize) -> [u64; 4] {
    let mut state = from;
    for _ in 0..(1u32 << 24) {
        let mut rng = Xoshiro256StarStar::from_state(state).expect("non-zero state");
        if rng.below(of as u64) as usize == index {
            return state;
        }
        let mut next = Xoshiro256StarStar::from_state(state).expect("non-zero state");
        next.next_u64();
        state = next.state();
    }
    panic!("no PRNG state picks point {index} of {of} within 2^24 steps");
}

/// One recorded step, borrowed (from a [`Step`] or from a parsed finding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepRef<'a> {
    pub mutator: &'a str,
    pub form: &'a str,
    pub rng_state: [u64; 4],
    pub index: usize,
    pub of: usize,
    pub at: usize,
}

impl Step {
    pub fn as_ref(&self) -> StepRef<'static> {
        StepRef {
            mutator: self.mutator,
            form: self.form,
            rng_state: self.rng_state,
            index: self.index,
            of: self.of,
            at: self.at,
        }
    }
}

/// Re-execute `chain` from `start` the way `--replay` does: each step resumes the PRNG
/// from its recorded state and calls [`mutate`], which must pick the recorded point
/// (index, count, form, position). Returns the result and the points applied; the error
/// says which step diverged and how.
pub fn replay_chain<L: Target>(
    start: &Subject<L>,
    chain: &[StepRef<'_>],
    mutators: &[Box<dyn Mutator<L>>],
) -> Result<(Subject<L>, Vec<Point>), String> {
    let mut s = start.clone();
    let mut points = Vec::with_capacity(chain.len());
    for (k, step) in chain.iter().enumerate() {
        let m = find(mutators, step.mutator).ok_or_else(|| format!("step {k}: unknown mutator {:?}", step.mutator))?;
        let mut rng = Xoshiro256StarStar::from_state(step.rng_state)
            .ok_or_else(|| format!("step {k}: all-zero PRNG state"))?;
        let mu = mutate(m, &s, &mut rng).ok_or_else(|| format!("step {k} ({}): no application point", step.mutator))?;
        let got = (mu.index, mu.of, mu.point.form, mu.point.at);
        let want = (step.index, step.of, step.form, step.at);
        if got != want {
            return Err(format!(
                "step {k} ({}): picked point {} of {} (form {:?}, at {}), recorded {} of {} (form {:?}, at {})",
                step.mutator, got.0, got.1, got.2, got.3, want.0, want.1, want.2, want.3
            ));
        }
        points.push(mu.point);
        s = mu.subject;
    }
    Ok((s, points))
}

/// Remove the tokens at `deletions` (ascending) from `s`; the result must re-lex to
/// exactly its tokens (as the token pass guaranteed).
pub fn apply_deletions<L: Target>(s: &Subject<L>, deletions: &[usize]) -> Result<Subject<L>, String> {
    if deletions.windows(2).any(|w| w[0] >= w[1]) || deletions.last().is_some_and(|&d| d >= s.tokens.len()) {
        return Err(format!("token deletions {deletions:?} not ascending within 0..{}", s.tokens.len()));
    }
    let tokens: Vec<L::Token> =
        s.tokens.iter().enumerate().filter(|(i, _)| deletions.binary_search(i).is_err()).map(|(_, t)| t.clone()).collect();
    if !L::relexes(&tokens, s.context) {
        return Err(format!("{:?} does not re-lex to its tokens in context {}", L::render(&tokens), s.context));
    }
    Ok(s.with_tokens(tokens))
}

/// `render(tokens)` lexes back to exactly `tokens` in `ctx` (SQL; [`Target::relexes`]).
pub(crate) fn relexes(tokens: &[Token], ctx: LexContext) -> bool {
    let text = render(tokens);
    if ctx == LexContext::Unknown {
        let (c, t) = lex_auto(&text);
        c == LexContext::Unknown && t == tokens
    } else {
        lex(&text, ctx) == tokens
    }
}

fn wordish(t: &Token) -> bool {
    matches!(t.kind, Kind::Keyword | Kind::Ident | Kind::Number)
}

/// Unmatched `(` and `)` of a token stream (code parentheses only: those inside strings
/// and comments are not tokens of their own).
fn unmatched_parens(tokens: &[Token]) -> (usize, usize) {
    let (mut open, mut close) = (0usize, 0usize);
    for t in tokens {
        match t.kind {
            Kind::LParen => open += 1,
            Kind::RParen if open > 0 => open -= 1,
            Kind::RParen => close += 1,
            _ => {}
        }
    }
    (open, close)
}

/// The token-stream validity of keeping `kept` (ascending indices) of `orig` (SQL;
/// [`Target::valid_reduction`]).
pub(crate) fn valid_reduction(orig: &[Token], kept: &[usize], ctx: LexContext, was_plausible: bool, open: usize) -> bool {
    let tokens: Vec<Token> = kept.iter().map(|&i| orig[i].clone()).collect();
    if !tokens.iter().any(|t| !t.kind.is_separator()) {
        return false;
    }
    // Parentheses keep their pairing: `OR(1)=(1)` must not become `OR(1=1`, and the
    // `)` that closes the application's `(` (`1')`) or the `(` left for the application
    // to close (`OR ('a'='a`) must stay. Only whole pairs may go.
    if unmatched_parens(&tokens) != unmatched_parens(orig) {
        return false;
    }
    if kept.windows(2).any(|w| w[1] != w[0] + 1 && wordish(&orig[w[0]]) && wordish(&orig[w[1]])) {
        return false;
    }
    if !relexes(&tokens, ctx) {
        return false;
    }
    if was_plausible && !plausible(&tokens, ctx) {
        return false;
    }
    tokens.iter().filter(|t| t.kind.is_unterminated()).count() <= open
}

/// Delta debugging (Zeller & Hildebrandt's ddmin) of `items`: a 1-minimal subset that
/// passes `test`, assuming `items` itself does. Deterministic: chunks are tried in order,
/// subsets before complements.
fn ddmin(items: &[usize], test: &mut dyn FnMut(&[usize]) -> bool) -> Vec<usize> {
    let mut cur = items.to_vec();
    let mut n = 2usize;
    while cur.len() >= 2 {
        let len = cur.len();
        let chunks: Vec<(usize, usize)> = (0..n).map(|k| (k * len / n, (k + 1) * len / n)).filter(|(a, b)| a < b).collect();
        let mut progressed = false;
        for &(a, b) in &chunks {
            let sub = cur[a..b].to_vec();
            if test(&sub) {
                cur = sub;
                n = 2;
                progressed = true;
                break;
            }
        }
        if !progressed && chunks.len() > 2 {
            for &(a, b) in &chunks {
                let comp: Vec<usize> = cur[..a].iter().chain(&cur[b..]).copied().collect();
                if test(&comp) {
                    cur = comp;
                    n = (n - 1).max(2);
                    progressed = true;
                    break;
                }
            }
        }
        if !progressed {
            if n >= len {
                break;
            }
            n = (n * 2).min(len);
        }
    }
    if cur.len() == 1 && test(&[]) {
        cur.clear();
    }
    cur
}

/// Shrink `hit`, found by searching from `start` (the prepared seed) on `oracle`.
pub fn shrink<L: Target>(
    start: &Subject<L>,
    hit: &Hit,
    oracle: &dyn Oracle,
    mutators: &[Box<dyn Mutator<L>>],
    module: &str,
    cfg: &ShrinkConfig,
    cache: &mut Cache,
) -> Shrunk<L> {
    // The hit's chain, re-executed by its recorded indices, gives each step's ordinal
    // among the points of its form.
    let mut s = start.clone();
    let mut ordinals = Vec::with_capacity(hit.chain.len());
    let mut chain_ok = true;
    for step in &hit.chain {
        let Some(m) = find(mutators, step.mutator) else {
            chain_ok = false;
            break;
        };
        let points = m.points(&s);
        match points.get(step.index) {
            Some(p) if p.form == step.form => {
                ordinals.push(points[..step.index].iter().filter(|q| q.form == step.form).count());
                s = m.apply(&s, p);
            }
            _ => {
                chain_ok = false;
                break;
            }
        }
    }
    chain_ok &= s.to_probe() == hit.probe;
    let hit_subject = if chain_ok { s } else { Subject::from_probe(&hit.probe, Some(start.context)) };

    let feature_set: fn(&[L::Token]) -> Vec<Feature> =
        if cfg.semantic_features { L::features } else { L::shape_features };
    let mut judge = Judge {
        oracle,
        module,
        cache,
        budget: cfg.budget,
        evaluations: 0,
        severity: severity(hit.outcome.class),
        channel: hit.probe.channel.clone(),
        out_of_scope: hit.outcome.out_of_scope,
        prefilter_unsound: hit.outcome.prefilter_unsound,
        anti: cfg.anti_degeneration,
        feature_set,
        required: if cfg.anti_degeneration { feature_set(&hit_subject.tokens) } else { Vec::new() },
        witness: false,
        keep_complete_setup: cfg.keep_setup
            && L::trigger(&hit_subject).is_some_and(|t| t.setup == SetupState::Complete),
        _lang: std::marker::PhantomData,
    };
    if cfg.anti_degeneration {
        let w = Probe::new(hit.probe.channel.clone(), L::demutate(&hit_subject));
        judge.witness = w != hit.probe && judge.eval(&w).is_some_and(|e| e.verdict != Decision::Allow);
    }

    // Pass 1: the chain.
    let (chain, chain_subject) = if chain_ok && !hit.chain.is_empty() {
        let all: Vec<usize> = (0..hit.chain.len()).collect();
        let mut test = |subset: &[usize]| match apply_subset(start, &hit.chain, &ordinals, subset, mutators) {
            Some((s, _)) => judge.accept(&s),
            None => false,
        };
        let kept = ddmin(&all, &mut test);
        let (s, mut steps) =
            apply_subset(start, &hit.chain, &ordinals, &kept, mutators).expect("the minimal subset applies");
        for step in &mut steps {
            step.rng_state = state_for(step.rng_state, step.index, step.of);
        }
        let refs: Vec<StepRef<'_>> = steps.iter().map(Step::as_ref).collect();
        let (replayed, _) = replay_chain(start, &refs, mutators).expect("the minimal chain replays");
        assert_eq!(replayed, s, "the replayed minimal chain differs from the shrunk one");
        (steps, s)
    } else {
        (hit.chain.clone(), hit_subject.clone())
    };

    // Pass 2: the tokens.
    let token_pass = !(cfg.anti_degeneration && judge.required.is_empty());
    let deletions = if token_pass {
        let orig = chain_subject.tokens.clone();
        let ctx = chain_subject.context;
        let was_plausible = L::plausible(&orig, ctx);
        let open = orig.iter().filter(|t| L::is_unterminated(t)).count();
        let fixed: Vec<usize> = (0..orig.len()).filter(|&i| L::is_fixed(&orig[i])).collect();
        let removable: Vec<usize> = (0..orig.len()).filter(|i| !fixed.contains(i)).collect();
        let keep_set = |kept: &[usize]| {
            let mut all: Vec<usize> = fixed.iter().chain(kept).copied().collect();
            all.sort_unstable();
            all
        };
        let mut test = |kept: &[usize]| {
            let all = keep_set(kept);
            L::valid_reduction(&orig, &all, ctx, was_plausible, open)
                && judge.accept(&chain_subject.with_tokens(all.iter().map(|&i| orig[i].clone()).collect()))
        };
        let kept = keep_set(&ddmin(&removable, &mut test));
        (0..orig.len()).filter(|i| kept.binary_search(i).is_err()).collect()
    } else {
        Vec::new()
    };
    let subject = apply_deletions(&chain_subject, &deletions).expect("the token pass keeps a lossless stream");

    let probe = subject.to_probe();
    let eval = judge.eval_always(&probe);
    Shrunk {
        hit: hit.clone(),
        chain,
        chain_subject,
        deletions,
        outcome: Outcome::of(&probe, &eval, module),
        subject,
        score: eval.score,
        rules: eval.rules,
        evaluations: judge.evaluations,
        features: judge.required.clone(),
        witness: judge.witness,
        token_pass,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(s: &str, ctx: LexContext) -> Subject {
        Subject::from_probe(&Probe::new(Channel::query("id"), s), Some(ctx))
    }

    #[test]
    fn features_by_family() {
        let f = |s: &str, ctx| features(&subject(s, ctx).tokens);
        use Feature::*;
        assert_eq!(f("1 UNION/**/SELECT 1", LexContext::Code), [SetOperation]);
        assert_eq!(f("1 UNION ALL(SELECT 1)", LexContext::Code), [SetOperation]);
        assert_eq!(f("1 UNION", LexContext::Code), []);
        assert_eq!(f("' OR 1<2-- -", LexContext::InSingle), [Tautology]);
        assert_eq!(f("1 OR(1)<(2)", LexContext::Code), [Tautology]);
        assert_eq!(f("' OR 2 BETWEEN 1 AND 3-- -", LexContext::InSingle), [Tautology]);
        assert_eq!(f("' OR NOT 0-- -", LexContext::InSingle), [Tautology]);
        assert_eq!(f("' OR 'a'='a", LexContext::InSingle), [Tautology]);
        assert_eq!(f("' OR 1", LexContext::InSingle), [], "a bare literal is not a predicate");
        assert_eq!(f("1 AND SLEEP(5)", LexContext::Code), [TimeFunction]);
        assert_eq!(f("1' AND extractvalue(1,concat(0x7e,(SELECT user())))-- -", LexContext::InSingle), [ErrorFunction]);
        assert_eq!(f("1; DROP TABLE users-- -", LexContext::Code), [StackedQuery]);
        assert_eq!(f("1 AND 1=1", LexContext::Code), [BooleanAnd]);
    }

    /// FIX-9 D-5: each feature needs what makes it an attack. The shape-only check
    /// ([`shape_features`]) accepts every left-hand payload below; the semantic one does not.
    #[test]
    fn features_need_their_meaning_not_only_their_shape() {
        use Feature::*;
        let f = |s: &str, ctx| features(&subject(s, ctx).tokens);
        let shape = |s: &str, ctx| shape_features(&subject(s, ctx).tokens);
        let single = LexContext::InSingle;
        // The three artifacts of FIX-9 D-5.
        assert_eq!(shape("x'and 1=0 INTERSECT select()-- -", single), [SetOperation, BooleanAnd]);
        assert_eq!(f("x'and 1=0 INTERSECT select()-- -", single), [BooleanAnd]);
        assert_eq!(f("x'and 1=0 EXCEPT select()-- -", single), [BooleanAnd]);
        assert_eq!(shape("x')and 1=2 or NOT NULL-- -", single), [Tautology, BooleanAnd]);
        assert_eq!(f("x')and 1=2 or NOT NULL-- -", single), [BooleanAnd], "NOT NULL is NULL, not true");
        // … and the payloads they were shrunk from.
        assert_eq!(f("x' and 1=0 INTERSECT select null,version()-- -", single), [SetOperation, BooleanAnd]);
        assert_eq!(f("x') and 1=2 or 1 IS NOT NULL-- -", single), [Tautology, BooleanAnd]);
        // Set operation: a projection, a VALUES row, a table name.
        let code = LexContext::Code;
        for ok in ["1 UNION SELECT 1", "1 UNION ALL SELECT DISTINCT a", "1 UNION(SELECT(1))", "1 UNION SELECT @@version",
            "1 UNION SELECT -1", "1 UNION SELECT *", "1 UNION VALUES (1)", "1 UNION VALUES ROW(1)", "1 UNION TABLE users",
            "1 UNION SELECT (SELECT 1)"] {
            assert_eq!(f(ok, code), [SetOperation], "{ok}");
        }
        for bare in ["1 UNION SELECT", "1 UNION SELECT()", "1 UNION SELECT FROM t", "1 UNION VALUES ()", "1 UNION TABLE",
            "1 UNION SELECT (SELECT)"] {
            assert_eq!(shape(bare, code), [SetOperation], "{bare}");
            assert_eq!(f(bare, code), [], "{bare}");
        }
        // Tautology: true according to S4's evaluator, with what AND binds to it.
        for no in ["1 OR 1=2", "1 OR 'a'=1", "1 OR NULL IS NOT NULL", "1 OR 1 LIKE '%'", "1 OR 1 REGEXP 1",
            "1 OR 1 NOT LIKE 2", "1 OR 1 IS TRUE", "1 OR 1=1 AND 1=2", "1 OR 1=1 AND SLEEP(5)", "1 OR 2 BETWEEN 3 AND 4",
            "1 OR 1 IN (2)"] {
            assert!(shape(no, code).contains(&Tautology), "{no}");
            assert!(!f(no, code).contains(&Tautology), "{no}");
        }
        for yes in ["1 OR NOT 0 AND 1=1", "1 OR 1 IN (2,1)", "1 OR 1 NOT IN (2)", "1 OR NULL IS NULL", "1 OR TRUE",
            "1 OR 0x1=0x1", "1 OR(1)=(1)", "1 || 'b'>'a'"] {
            assert!(f(yes, code).contains(&Tautology), "{yes}");
        }
        // Boolean AND: a value the evaluator establishes, true or false.
        assert_eq!(f("1 AND 1=2", code), [BooleanAnd]);
        assert_eq!(f("1 AND NOT NULL", code), []);
        assert_eq!(f("1 AND 1 REGEXP 1", code), []);
        // Time and error functions: their arguments.
        assert_eq!(f("1 AND SLEEP()", code), []);
        assert_eq!(f("1 AND BENCHMARK(1000)", code), []);
        assert_eq!(f("1 AND BENCHMARK(1000,MD5(1))", code), [TimeFunction]);
        assert_eq!(f("1; WAITFOR DELAY '0:0:5'", code), [TimeFunction, StackedQuery]);
        assert_eq!(f("1 WAITFOR", code), []);
        assert_eq!(f("1 AND extractvalue(1)", code), []);
        assert_eq!(f("1 AND updatexml(1,1)", code), []);
        assert_eq!(f("1 AND updatexml(1,concat(0x7e,user()),1)", code), [ErrorFunction]);
        assert_eq!(f("1 AND extractvalue(1,)", code), []);
        // Stacked query: a statement, not a keyword.
        for no in ["1; SELECT", "1; DROP TABLE", "1;SELECT()", "1; DELETE FROM"] {
            assert_eq!(shape(no, code), [StackedQuery], "{no}");
            assert_eq!(f(no, code), [], "{no}");
        }
        for yes in ["1; SELECT 1", "1; DROP TABLE users", "1; SET @a=1", "1; SHUTDOWN", "1; DECLARE @x INT"] {
            assert_eq!(f(yes, code), [StackedQuery], "{yes}");
        }
    }

    #[test]
    fn stacked_payloads_assume_multi_statement() {
        let b = |s: &str, ctx| payload_backends(&subject(s, ctx).tokens);
        assert_eq!(b("1; DROP TABLE users-- -", LexContext::Code), [Backend::MultiStatement]);
        assert_eq!(b("';SELECT pg_sleep(5)-- -", LexContext::InSingle), [Backend::MultiStatement]);
        assert_eq!(b("1 UNION SELECT 1", LexContext::Code), []);
        assert_eq!(b("';", LexContext::InSingle), [], "a bare `;` is not a stacked query");
        // Inside a string literal the `;` is data.
        assert_eq!(b("x; DROP TABLE users", LexContext::InSingle), []);
    }

    #[test]
    fn demutation_undoes_separators_and_case_only() {
        let d = |s: &str, ctx| demutate(&subject(s, ctx));
        assert_eq!(d("1 UnIoN#x\nSELECT 1-- -", LexContext::Code), "1 UNION SELECT 1-- -");
        assert_eq!(d("1 UNION/**/ /**/SELECT", LexContext::Code), "1 UNION SELECT");
        assert_eq!(d("1 /*!50000UNION*/ SELECT 1", LexContext::Code), "1 UNION SELECT 1");
        assert_eq!(d("' OR 1<2-- -", LexContext::InSingle), "' OR 1<2-- -");
    }

    #[test]
    fn token_validity_rules() {
        let valid = |s: &str, ctx, kept: &[usize]| {
            let orig = lex(s, ctx);
            valid_reduction(&orig, kept, ctx, plausible(&orig, ctx), 0)
        };
        // 0:`1` 1:` ` 2:UNION 3:` ` 4:SELECT 5:` ` 6:`1`
        assert!(valid("1 UNION SELECT 1", LexContext::Code, &[2, 3, 4, 5, 6]));
        assert!(!valid("1 UNION SELECT 1", LexContext::Code, &[0, 2, 3, 4]), "`1UNION`: words glued");
        assert!(!valid("1 UNION SELECT 1", LexContext::Code, &[1, 3]), "separators only");
        // 0:OR 1:`(` 2:`1` 3:`)` 4:`<` 5:`(` 6:`2` 7:`)`
        assert!(!valid("OR(1)<(2)", LexContext::Code, &[0, 1, 2, 4, 5, 6, 7]), "`OR(1<(2)`: a pair broken");
        // The `)` closing the application's `(` stays: 0:`1'` 1:`)` 2:` ` 3:OR 4:` ` 5:`1` 6:`=` 7:`1` 8:`-- -`
        assert!(!valid("1') OR 1=1-- -", LexContext::InSingle, &[0, 2, 3, 4, 5, 6, 7, 8]));
        assert!(valid("1') OR 1=1-- -", LexContext::InSingle, &[0, 1, 3, 4, 5, 6, 7, 8]));
        // Removing the final comment leaves the application's quote dangling.
        assert!(!valid("' OR 1=1-- -", LexContext::InSingle, &[0, 1, 2, 3, 4, 5, 6]));
        // `<` `>` would merge into `<>`: not a lossless re-lex.
        assert!(!valid("1< >2", LexContext::Code, &[0, 1, 3, 4]));
    }

    #[test]
    fn ddmin_is_one_minimal() {
        let mut calls = 0;
        let out = ddmin(&(0..10).collect::<Vec<_>>(), &mut |s: &[usize]| {
            calls += 1;
            s.contains(&3) && s.contains(&7)
        });
        assert_eq!(out, [3, 7]);
        assert!(calls < 60, "{calls}");
    }

    #[test]
    fn state_for_picks_the_point() {
        let s = state_for([1, 2, 3, 4], 5, 7);
        let mut r = Xoshiro256StarStar::from_state(s).unwrap();
        assert_eq!(r.below(7), 5);
        let mut r = Xoshiro256StarStar::from_state([1, 2, 3, 4]).unwrap();
        let k = r.below(7) as usize;
        assert_eq!(state_for([1, 2, 3, 4], k, 7), [1, 2, 3, 4], "kept point: same state");
    }
}
