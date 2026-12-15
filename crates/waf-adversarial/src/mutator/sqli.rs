// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The SQLi mutators of PR-3, in the priority order fixed by the PR-0 spike (plan §2.3):
//! S4 → S2 → S3 → S1 → S10 → S6. Every one acts at token boundaries only (see
//! [`crate::mutator`]); the forms each produces, and the backend each form assumes, are
//! listed on the mutator. Since M2 already covers the PR-0 candidates on the real WAF,
//! the forms here are the variants the plan leaves to the fuzzer; the original PR-0
//! bypasses are reproduced on the ablated fixtures (`tests/mutators.rs`).

use crate::probe::{Channel, MultipartPart};
use crate::sql_lex::{lex, string_value, Kind, LexContext, Token};

use super::{Backend, Encoding, Mutator, Point, Semantics, Status, Subject};

/// The PR-3 SQLi mutators, in priority order (S4, S2, S3, S1, S10, S6), then S7, then S11
/// (added last, so the order of the others is unchanged). S6 and S7 are neutralized:
/// restricting a run to them is the non-regression check.
pub fn sqli_mutators() -> Vec<Box<dyn Mutator>> {
    vec![
        Box::new(s4_tautology()),
        Box::new(s2_parens()),
        Box::new(s3_keyword()),
        Box::new(s1_line_comment()),
        Box::new(s10_channel()),
        Box::new(s6_block_comment()),
        Box::new(s7_whitespace_case()),
        Box::new(s11_glued_keyword()),
    ]
}

pub fn s4_tautology() -> Tautology {
    Tautology
}
pub fn s2_parens() -> Parens {
    Parens
}
pub fn s3_keyword() -> KeywordVariant {
    KeywordVariant
}
pub fn s1_line_comment() -> LineComment {
    LineComment
}
pub fn s10_channel() -> ChannelMove {
    ChannelMove
}
pub fn s6_block_comment() -> BlockComment {
    BlockComment
}
pub fn s7_whitespace_case() -> WhitespaceCase {
    WhitespaceCase
}

// ── token helpers ──────────────────────────────────────────────────────────────

fn ws(t: &Token) -> bool {
    t.kind == Kind::Whitespace
}

/// A token that glues to an adjacent word (`ORtrue` would be one identifier).
fn wordish(t: &Token) -> bool {
    matches!(t.kind, Kind::Keyword | Kind::Ident | Kind::Number)
}

/// Code-level tokens of a form string (forms are always code).
fn form_tokens(form: &str) -> Vec<Token> {
    lex(form, LexContext::Code)
}

/// Replace `tokens[start..end]` with `new`, adding a single space where a word-ish token
/// would otherwise touch a word-ish token of the replacement (keeps the token boundary).
fn splice(tokens: &[Token], start: usize, end: usize, new: Vec<Token>) -> Vec<Token> {
    let mut out = Vec::with_capacity(tokens.len() + new.len() + 2);
    out.extend_from_slice(&tokens[..start]);
    if let (Some(prev), Some(first)) = (out.last(), new.first()) {
        if wordish(prev) && wordish(first) {
            out.push(Token::new(Kind::Whitespace, " "));
        }
    }
    let last_new = new.last().cloned();
    out.extend(new);
    if let (Some(last), Some(next)) = (last_new, tokens.get(end)) {
        if wordish(&last) && wordish(next) {
            out.push(Token::new(Kind::Whitespace, " "));
        }
    }
    out.extend_from_slice(&tokens[end..]);
    out
}

/// Index of the next non-whitespace token at or after `i`.
fn skip_ws(tokens: &[Token], mut i: usize) -> usize {
    while i < tokens.len() && ws(&tokens[i]) {
        i += 1;
    }
    i
}

/// Whitespace tokens with a non-separator token on both sides: a token boundary inside
/// the code, where a separator may be swapped for another (S1, S6).
fn inner_whitespace(tokens: &[Token]) -> Vec<usize> {
    (1..tokens.len().saturating_sub(1))
        .filter(|&i| ws(&tokens[i]) && !tokens[i - 1].kind.is_separator() && !tokens[i + 1].kind.is_separator())
        .collect()
}

// ── literal evaluation (S4 tautology recognition) ──────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Num(f64),
    Str(String),
    Null,
}

fn value(t: &Token) -> Option<Val> {
    match t.kind {
        Kind::Number => {
            let s = t.text.to_ascii_lowercase();
            if let Some(hex) = s.strip_prefix("0x") {
                return u64::from_str_radix(hex, 16).ok().map(|v| Val::Num(v as f64));
            }
            if let Some(bin) = s.strip_prefix("0b") {
                return u64::from_str_radix(bin, 2).ok().map(|v| Val::Num(v as f64));
            }
            s.parse::<f64>().ok().map(Val::Num)
        }
        Kind::Str { .. } => string_value(t).map(Val::Str),
        Kind::Keyword if t.is_kw("TRUE") => Some(Val::Num(1.0)),
        Kind::Keyword if t.is_kw("FALSE") => Some(Val::Num(0.0)),
        Kind::Keyword if t.is_kw("NULL") => Some(Val::Null),
        _ => None,
    }
}

fn compare(a: &Val, op: &str, b: &Val) -> Option<bool> {
    use std::cmp::Ordering;
    let ord = match (a, b) {
        (Val::Num(x), Val::Num(y)) => x.partial_cmp(y)?,
        (Val::Str(x), Val::Str(y)) => x.cmp(y),
        _ => return None,
    };
    Some(match op.to_ascii_uppercase().as_str() {
        "=" | "<=>" => ord == Ordering::Equal,
        "LIKE" => match (a, b) {
            (_, Val::Str(p)) if p.contains(['%', '_']) => return None,
            _ => ord == Ordering::Equal,
        },
        "!=" | "<>" => ord != Ordering::Equal,
        "<" => ord == Ordering::Less,
        ">" => ord == Ordering::Greater,
        "<=" => ord != Ordering::Greater,
        ">=" => ord != Ordering::Less,
        _ => return None,
    })
}

/// True when `core` (the operand of an OR, whitespace removed) is a constant tautology
/// in one of the shapes the plan lists: `N`, `TRUE`, `NOT 0`, `a <op> b`, `a LIKE b`,
/// `a BETWEEN b AND c`, `a [NOT] IN (…)`, `a IS [NOT] NULL`, over number / string /
/// NULL literals. Conservative: anything else is "not a tautology" and left alone, so S4
/// never rewrites a predicate whose truth it cannot establish.
fn is_tautology(core: &[&Token]) -> bool {
    predicate_truth(core) == Some(true)
}

/// The truth value of the constant predicate `core` (whitespace removed), in the shapes of
/// [`is_tautology`]: `Some(true)` / `Some(false)` when the evaluator establishes it, `None`
/// when it cannot (an unknown shape or operand, a comparison of a string with a number, a
/// `LIKE` pattern with a wildcard, `NOT NULL`, a bare NULL or string, …). S4's
/// [`is_tautology`] is exactly `== Some(true)`; the shrinker's attack features
/// ([`crate::shrink::features`]) use the same function, so a reduction counts as a
/// tautology only when S4 itself would call it one.
pub(crate) fn predicate_truth(core: &[&Token]) -> Option<bool> {
    let v = |i: usize| core.get(i).and_then(|t| value(t));
    // a IS NULL / a IS NOT NULL
    if core.len() >= 3 && core[1].is_kw("IS") {
        let neg = core.len() == 4 && core[2].is_kw("NOT");
        if core.len() != 3 + usize::from(neg) || !core[core.len() - 1].is_kw("NULL") {
            return None;
        }
        return v(0).map(|a| (a == Val::Null) != neg);
    }
    match core.len() {
        // N (non-zero) / TRUE
        1 => match v(0) {
            Some(Val::Num(n)) => Some(n != 0.0),
            _ => None,
        },
        // NOT 0
        2 => match (core[0].is_kw("NOT"), v(1)) {
            (true, Some(Val::Num(n))) => Some(n == 0.0),
            _ => None,
        },
        // a <op> b / a LIKE b
        3 => {
            let op = match core[1].kind {
                Kind::Operator => core[1].text.clone(),
                Kind::Keyword if core[1].is_kw("LIKE") => "LIKE".to_string(),
                _ => return None,
            };
            compare(&v(0)?, &op, &v(2)?)
        }
        // a BETWEEN b AND c
        5 if core[1].is_kw("BETWEEN") => match (core[3].is_kw("AND"), v(0), v(2), v(4)) {
            (true, Some(a), Some(lo), Some(hi)) => Some(compare(&lo, "<=", &a)? && compare(&a, "<=", &hi)?),
            _ => None,
        },
        // a [NOT] IN ( x, y, … )
        _ => {
            let (neg, open) = if core.len() > 3 && core[1].is_kw("NOT") && core[2].is_kw("IN") {
                (true, 3)
            } else if core.len() > 2 && core[1].is_kw("IN") {
                (false, 2)
            } else {
                return None;
            };
            if core[open].kind != Kind::LParen || core[core.len() - 1].kind != Kind::RParen {
                return None;
            }
            let a = v(0)?;
            let items = &core[open + 1..core.len() - 1];
            if items.is_empty() || items.len().is_multiple_of(2) {
                return None;
            }
            let mut found = false;
            for (k, t) in items.iter().enumerate() {
                if k % 2 == 1 {
                    if t.kind != Kind::Comma {
                        return None;
                    }
                    continue;
                }
                let x = value(t)?;
                found |= compare(&a, "=", &x) == Some(true);
            }
            Some(found != neg)
        }
    }
}

// ── S4 · tautology equivalences ────────────────────────────────────────────────

/// S4 — replace a constant tautology after `OR` / `||` with an equivalent one, and swap
/// `OR` ↔ `||`. Only constant tautologies the mutator can evaluate are rewritten.
///
/// Forms (closed operand, i.e. the payload goes on after it or comments the rest out):
/// `between` `2 BETWEEN 1 AND 3`, `in-list` `1 IN (1)`, `is-null` `NULL IS NULL`,
/// `is-not-null` `1 IS NOT NULL`, `lt` `1<2`, `like` `1 LIKE 1`, `str-eq` `'ab'='ab'`,
/// `str-gt` `'b'>'a'` — all standard SQL ([`Backend::None`]); `true` `true` and
/// `not-zero` `NOT 0` — [`Backend::MySql`] (also SQLite; `true` also Postgres; neither
/// in MSSQL). Forms when the operand ENDS the payload inside an open string (the
/// application supplies the closing quote, `' OR 'a'='a`): `str-eq` `'ab'='ab`,
/// `str-gt` `'b'>'a`, `str-ne` `'a'<>'b`, `str-like` `'a' LIKE 'a`, `str-between`
/// `'b' BETWEEN 'a' AND 'c` — standard. Operator forms: `pipes` `OR` → `||`
/// ([`Backend::MySql`], non-ANSI `sql_mode`; `||` is concatenation elsewhere), `or-word`
/// `||` → `OR` (standard).
///
/// M2-F1 now covers, anchored on a breakout quote / `)`: quoted-string comparisons
/// (`=` `<>` `!=` `LIKE` `IN (`) and `BETWEEN`; E-2 covers numeric `<` `>` `LIKE` and
/// hex/scientific `=`. M2-F6 covers every closed form above (a predicate made only of
/// literals after `OR` / `||`), anchored on a breakout quote / `)` or a value-start number.
/// Left to the fuzzer: an `OR` after an identifier or mid-value with no quote before it
/// (`x OR NOT 0`), and MySQL `!0` (see `sqli.rs`).
pub struct Tautology;

const TAUT_CLOSED: &[(&str, &str, Backend)] = &[
    ("between", "2 BETWEEN 1 AND 3", Backend::None),
    ("in-list", "1 IN (1)", Backend::None),
    ("is-null", "NULL IS NULL", Backend::None),
    ("is-not-null", "1 IS NOT NULL", Backend::None),
    ("lt", "1<2", Backend::None),
    ("like", "1 LIKE 1", Backend::None),
    ("str-eq", "'ab'='ab'", Backend::None),
    ("str-gt", "'b'>'a'", Backend::None),
    ("true", "true", Backend::MySql),
    ("not-zero", "NOT 0", Backend::MySql),
];

const TAUT_OPEN: &[(&str, &str, Backend)] = &[
    ("str-eq", "'ab'='ab", Backend::None),
    ("str-gt", "'b'>'a", Backend::None),
    ("str-ne", "'a'<>'b", Backend::None),
    ("str-like", "'a' LIKE 'a", Backend::None),
    ("str-between", "'b' BETWEEN 'a' AND 'c", Backend::None),
];

/// The operand of the `OR` / `||` at `or`: `[start, end)` without surrounding
/// whitespace, stopping at a comment, `;`, an unmatched `)`, or a top-level
/// `AND` / `OR` / `XOR` / `||` (the `AND` of a `BETWEEN … AND …` belongs to it).
fn or_operand(tokens: &[Token], or: usize) -> Option<(usize, usize)> {
    let start = skip_ws(tokens, or + 1);
    let (mut j, mut depth, mut between) = (start, 0usize, false);
    while j < tokens.len() {
        let t = &tokens[j];
        match t.kind {
            Kind::LineComment | Kind::BlockComment { .. } | Kind::Semicolon => break,
            Kind::LParen => depth += 1,
            Kind::RParen if depth == 0 => break,
            Kind::RParen => depth -= 1,
            Kind::Keyword if depth == 0 && t.is_kw("BETWEEN") => between = true,
            Kind::Keyword if depth == 0 && t.is_kw("AND") && between => between = false,
            Kind::Keyword if depth == 0 && (t.is_kw("AND") || t.is_kw("OR") || t.is_kw("XOR")) => break,
            Kind::Operator if depth == 0 && (t.text == "||" || t.text == "&&") => break,
            _ => {}
        }
        j += 1;
    }
    let mut end = j;
    while end > start && ws(&tokens[end - 1]) {
        end -= 1;
    }
    (end > start).then_some((start, end))
}

fn is_or(t: &Token) -> bool {
    t.is_kw("OR") || (t.kind == Kind::Operator && t.text == "||")
}

/// `Some(open_tail)` when the operand at `[start, end)` is a tautology; `open_tail` =
/// it ends the payload inside an open string literal.
fn tautology_site(tokens: &[Token], start: usize, end: usize) -> Option<bool> {
    let span = &tokens[start..end];
    if span.iter().any(|t| t.kind.is_separator() && !ws(t)) {
        return None;
    }
    let core: Vec<&Token> = span.iter().filter(|t| !ws(t)).collect();
    let open_tail = core.last().is_some_and(|t| t.kind == Kind::Str { closed: false });
    if open_tail && end != tokens.len() {
        return None;
    }
    // Every other literal must be closed; an open string only as the very last token.
    if core.iter().rev().skip(1).any(|t| t.kind.is_unterminated()) {
        return None;
    }
    is_tautology(&core).then_some(open_tail)
}

impl Mutator for Tautology {
    fn id(&self) -> &'static str {
        "s4-tautology"
    }
    fn forms(&self) -> Vec<&'static str> {
        super::unique_forms(TAUT_CLOSED.iter().chain(TAUT_OPEN).map(|f| f.0).chain(["pipes", "or-word"]))
    }
    fn backend(&self) -> Backend {
        Backend::MySql
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        let t = &s.tokens;
        let mut out = Vec::new();
        for (i, tok) in t.iter().enumerate() {
            if !is_or(tok) {
                continue;
            }
            let Some((start, end)) = or_operand(t, i) else { continue };
            let Some(open_tail) = tautology_site(t, start, end) else { continue };
            let current: String = t[start..end].iter().map(|x| x.text.as_str()).collect();
            let forms = if open_tail { TAUT_OPEN } else { TAUT_CLOSED };
            for &(form, text, backend) in forms {
                if !text.eq_ignore_ascii_case(&current) {
                    out.push(Point { at: i, form, backend, semantics: Semantics::Exact });
                }
            }
            let (form, backend) = if tok.is_kw("OR") { ("pipes", Backend::MySql) } else { ("or-word", Backend::None) };
            out.push(Point { at: i, form, backend, semantics: Semantics::Exact });
        }
        out
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        let t = &s.tokens;
        match p.form {
            "pipes" => s.with_tokens(splice(t, p.at, p.at + 1, vec![Token::new(Kind::Operator, "||")])),
            "or-word" => s.with_tokens(splice(t, p.at, p.at + 1, vec![Token::new(Kind::Keyword, "OR")])),
            form => {
                let (start, end) = or_operand(t, p.at).expect("point from points()");
                let open_tail = t[end - 1].kind == Kind::Str { closed: false };
                let table = if open_tail { TAUT_OPEN } else { TAUT_CLOSED };
                let text = table.iter().find(|(f, ..)| *f == form).expect("known form").1;
                s.with_tokens(splice(t, start, end, form_tokens(text)))
            }
        }
    }
}

// ── S2 · parentheses instead of whitespace ─────────────────────────────────────

/// S2 — parentheses where the signatures expect whitespace.
///
/// Forms: `union-paren` `UNION SELECT …` → `UNION(SELECT …)`, `union-space-paren` →
/// `UNION (SELECT …)` (the closing `)` goes after the SELECT, before a trailing comment /
/// `;` / unmatched `)`); `or-paren` `OR 1=1` → `OR(1)=(1)` (single-literal operands).
/// Backend [`Backend::MySql`] (also Postgres, plan §2.3).
///
/// M2-F2 now covers `UNION` + 1-4 `(` + a SQL projection (literal, `*`, `@@`, quote,
/// `(`, `-`, `NULL`, or an identifier followed by `,` `(` `FROM`); left to the fuzzer:
/// `UNION (SELECT <bare identifier>)` — which these forms produce on such seeds.
pub struct Parens;

/// `UNION [ALL|DISTINCT] SELECT` at `u`: `(whitespace index before SELECT, SELECT index)`
/// when every separator is plain whitespace.
fn union_select(t: &[Token], u: usize) -> Option<(usize, usize)> {
    if !t[u].is_kw("UNION") {
        return None;
    }
    let mut j = u + 1;
    if !t.get(j).is_some_and(ws) {
        return None;
    }
    j += 1;
    if t.get(j).is_some_and(|x| x.is_kw("ALL") || x.is_kw("DISTINCT")) {
        j += 1;
        if !t.get(j).is_some_and(ws) {
            return None;
        }
        j += 1;
    }
    t.get(j).is_some_and(|x| x.is_kw("SELECT")).then_some((j - 1, j))
}

/// Where a `)` closing a parenthesised SELECT starting at `sel` goes: after the last
/// non-whitespace token before a trailing line comment, a top-level `;`, an unmatched
/// `)` or the end. `None` when the SELECT ends inside an unterminated literal / comment
/// (a `)` there would be swallowed).
fn select_end(t: &[Token], sel: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = sel;
    while j < t.len() {
        match t[j].kind {
            // An open literal or a possibly-quoted region: a `)` after it could land inside.
            k if k.is_unterminated() || k == Kind::Ambiguous => return None,
            Kind::LParen => depth += 1,
            Kind::RParen if depth == 0 => break,
            Kind::RParen => depth -= 1,
            Kind::Semicolon | Kind::LineComment if depth == 0 => break,
            _ => {}
        }
        j += 1;
    }
    while j > sel && ws(&t[j - 1]) {
        j -= 1;
    }
    Some(j)
}

/// `OR <ws> L <op> R` with single-literal operands: `(L index, R index)`.
fn or_simple_comparison(t: &[Token], or: usize) -> Option<(usize, usize)> {
    if !t[or].is_kw("OR") || !t.get(or + 1).is_some_and(ws) {
        return None;
    }
    let (l, o, r) = (or + 2, or + 3, or + 4);
    let lit = |i: usize| t.get(i).is_some_and(|x| matches!(x.kind, Kind::Number | Kind::Str { closed: true }));
    let cmp = t.get(o).is_some_and(|x| {
        x.kind == Kind::Operator && matches!(x.text.as_str(), "=" | "<>" | "!=" | "<" | ">" | "<=" | ">=" | "<=>")
    });
    let after_ok = t.get(r + 1).is_none_or(|x| x.kind.is_separator() || matches!(x.kind, Kind::RParen | Kind::Semicolon));
    (lit(l) && cmp && lit(r) && after_ok).then_some((l, r))
}

impl Mutator for Parens {
    fn id(&self) -> &'static str {
        "s2-parens"
    }
    fn forms(&self) -> Vec<&'static str> {
        vec!["union-paren", "union-space-paren", "or-paren"]
    }
    fn backend(&self) -> Backend {
        Backend::MySql
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        let t = &s.tokens;
        let mut out = Vec::new();
        for i in 0..t.len() {
            if let Some((_, sel)) = union_select(t, i) {
                if select_end(t, sel).is_some() {
                    for form in ["union-paren", "union-space-paren"] {
                        out.push(Point { at: i, form, backend: Backend::MySql, semantics: Semantics::Exact });
                    }
                }
            }
            if or_simple_comparison(t, i).is_some() {
                out.push(Point { at: i, form: "or-paren", backend: Backend::MySql, semantics: Semantics::Exact });
            }
        }
        out
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        let t = &s.tokens;
        let open = Token::new(Kind::LParen, "(");
        let close = Token::new(Kind::RParen, ")");
        match p.form {
            "or-paren" => {
                let (l, r) = or_simple_comparison(t, p.at).expect("point from points()");
                let mut out = t[..=p.at].to_vec();
                out.extend([open.clone(), t[l].clone(), close.clone(), t[l + 1].clone(), open, t[r].clone(), close]);
                out.extend_from_slice(&t[r + 1..]);
                s.with_tokens(out)
            }
            form => {
                let (w, sel) = union_select(t, p.at).expect("point from points()");
                let end = select_end(t, sel).expect("point from points()");
                let mut out = t[..w].to_vec();
                if form == "union-space-paren" {
                    out.push(t[w].clone());
                }
                out.push(open);
                out.extend_from_slice(&t[sel..end]);
                out.push(close);
                out.extend_from_slice(&t[end..]);
                s.with_tokens(out)
            }
        }
    }
}

// ── S3 · keyword variants ──────────────────────────────────────────────────────

/// S3 — keyword and set-operator variants of `UNION [ALL|DISTINCT] SELECT`.
///
/// Forms: `distinct` (insert `DISTINCT`, or `ALL` → `DISTINCT`; [`Backend::MySql`], also
/// Postgres), `all` (insert `ALL`, or `DISTINCT` → `ALL`; standard, attack-equivalent:
/// duplicates kept); `table` `SELECT * FROM t` → `TABLE t` ([`Backend::MySql`] 8.0.19+,
/// also Postgres); `values-row` `SELECT 1,2` → `VALUES ROW(1,2)` ([`Backend::MySql`]
/// 8.0.19+); `values` → `VALUES (1,2)` ([`Backend::Postgres`], also SQLite); `intersect`
/// / `except` `UNION` → `INTERSECT` / `EXCEPT` ([`Backend::Postgres`], also MSSQL,
/// SQLite, MySQL 8.0.31+; attack-equivalent: extraction becomes a boolean probe).
///
/// M2-F2 now covers `UNION DISTINCT|ALL SELECT`; left to the fuzzer (plan §2.3): `UNION
/// TABLE` / `UNION VALUES`, `INTERSECT` / `EXCEPT`.
pub struct KeywordVariant;

struct UnionShape {
    /// Index of the `ALL` / `DISTINCT` modifier, if any.
    modifier: Option<usize>,
    /// Index of `SELECT`.
    select: usize,
}

fn union_shape(t: &[Token], u: usize) -> Option<UnionShape> {
    let (_, select) = union_select(t, u)?;
    let modifier = (select - 2 > u).then_some(select - 2);
    Some(UnionShape { modifier, select })
}

/// After `SELECT <ws>`: `* FROM <table>` up to the end of the statement →
/// `(table token index)`.
fn select_star_from(t: &[Token], sel: usize) -> Option<usize> {
    let star = skip_ws(t, sel + 1);
    let from = skip_ws(t, star + 1);
    let table = skip_ws(t, from + 1);
    let ok = star > sel + 1
        && t.get(star).is_some_and(|x| x.kind == Kind::Operator && x.text == "*")
        && t.get(from).is_some_and(|x| x.is_kw("FROM"))
        && t.get(table).is_some_and(|x| matches!(x.kind, Kind::Ident | Kind::QuotedIdent { closed: true }))
        && statement_ends(t, table + 1);
    ok.then_some(table)
}

/// Only whitespace, then the end / a line comment / `;` from `i`.
fn statement_ends(t: &[Token], i: usize) -> bool {
    let j = skip_ws(t, i);
    t.get(j).is_none_or(|x| matches!(x.kind, Kind::LineComment | Kind::Semicolon))
}

/// After `SELECT <ws>`: a projection of literals only (`1,2`, `NULL,'a'`) up to the end
/// of the statement → the literal indices.
fn literal_projection(t: &[Token], sel: usize) -> Option<Vec<usize>> {
    let mut items = Vec::new();
    let mut j = skip_ws(t, sel + 1);
    if j == sel + 1 {
        return None;
    }
    loop {
        let x = t.get(j)?;
        if !(matches!(x.kind, Kind::Number | Kind::Str { closed: true }) || x.is_kw("NULL")) {
            return None;
        }
        items.push(j);
        let k = skip_ws(t, j + 1);
        match t.get(k) {
            Some(c) if c.kind == Kind::Comma => j = skip_ws(t, k + 1),
            _ if statement_ends(t, j + 1) => return Some(items),
            _ => return None,
        }
    }
}

impl Mutator for KeywordVariant {
    fn id(&self) -> &'static str {
        "s3-keyword"
    }
    fn forms(&self) -> Vec<&'static str> {
        vec!["distinct", "all", "table", "values-row", "values", "intersect", "except"]
    }
    fn backend(&self) -> Backend {
        Backend::Postgres
    }
    fn preserves_semantics(&self) -> bool {
        false
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        let t = &s.tokens;
        let mut out = Vec::new();
        for u in 0..t.len() {
            let Some(shape) = union_shape(t, u) else { continue };
            let point = |form, backend, semantics| Point { at: u, form, backend, semantics };
            let modifier = shape.modifier.map(|m| t[m].text.to_ascii_uppercase());
            if modifier.as_deref() != Some("DISTINCT") {
                out.push(point("distinct", Backend::MySql, Semantics::AttackEquivalent));
            }
            if modifier.as_deref() != Some("ALL") {
                out.push(point("all", Backend::None, Semantics::AttackEquivalent));
            }
            if select_star_from(t, shape.select).is_some() {
                out.push(point("table", Backend::MySql, Semantics::Exact));
            }
            if literal_projection(t, shape.select).is_some() {
                out.push(point("values-row", Backend::MySql, Semantics::Exact));
                out.push(point("values", Backend::Postgres, Semantics::Exact));
            }
            out.push(point("intersect", Backend::Postgres, Semantics::AttackEquivalent));
            out.push(point("except", Backend::Postgres, Semantics::AttackEquivalent));
        }
        out
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        let t = &s.tokens;
        let shape = union_shape(t, p.at).expect("point from points()");
        let kw = |w: &str| Token::new(Kind::Keyword, w);
        let sp = || Token::new(Kind::Whitespace, " ");
        let tokens = match p.form {
            "distinct" | "all" => {
                let word = if p.form == "distinct" { "DISTINCT" } else { "ALL" };
                match shape.modifier {
                    Some(m) => splice(t, m, m + 1, vec![kw(word)]),
                    None => splice(t, p.at + 1, p.at + 1, vec![sp(), kw(word)]),
                }
            }
            "table" => {
                let table = select_star_from(t, shape.select).expect("point from points()");
                splice(t, shape.select, table + 1, vec![kw("TABLE"), sp(), t[table].clone()])
            }
            "values-row" | "values" => {
                let items = literal_projection(t, shape.select).expect("point from points()");
                let mut text = String::from(if p.form == "values-row" { "VALUES ROW(" } else { "VALUES (" });
                for (k, &i) in items.iter().enumerate() {
                    if k > 0 {
                        text.push(',');
                    }
                    text.push_str(&t[i].text);
                }
                text.push(')');
                splice(t, shape.select, items[items.len() - 1] + 1, form_tokens(&text))
            }
            "intersect" => splice(t, p.at, p.at + 1, vec![kw("INTERSECT")]),
            "except" => splice(t, p.at, p.at + 1, vec![kw("EXCEPT")]),
            other => unreachable!("unknown S3 form {other}"),
        };
        s.with_tokens(tokens)
    }
}

// ── S1 · line comment between tokens ───────────────────────────────────────────

/// S1 — replace the whitespace between two code tokens with a line comment and a
/// newline. Forms: `hash` `#\n` ([`Backend::MySql`]), `dash` `-- \n` (standard: MySQL,
/// Postgres, MSSQL, SQLite; MySQL needs the space after `--`, which the form has).
///
/// NOT cancelled by the normalizer (`waf-detection/src/sqli.rs:182-184` @ f874a88: the
/// collapse handles block comments only). PR-0: `UNION#x%0aSELECT` B0 at PL1.
pub struct LineComment;

impl Mutator for LineComment {
    fn id(&self) -> &'static str {
        "s1-line-comment"
    }
    fn forms(&self) -> Vec<&'static str> {
        vec!["hash", "dash"]
    }
    fn backend(&self) -> Backend {
        Backend::MySql
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        let mut out = Vec::new();
        for i in inner_whitespace(&s.tokens) {
            out.push(Point { at: i, form: "hash", backend: Backend::MySql, semantics: Semantics::Exact });
            out.push(Point { at: i, form: "dash", backend: Backend::None, semantics: Semantics::Exact });
        }
        out
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        // One token: the line break that ends a line comment belongs to it (as the lexer
        // reads it), so no later mutator sees it as a separator.
        let comment = if p.form == "hash" { "#\n" } else { "-- \n" };
        let new = vec![Token::new(Kind::LineComment, comment)];
        s.with_tokens(splice(&s.tokens, p.at, p.at + 1, new))
    }
}

// ── S10 · channel move ─────────────────────────────────────────────────────────

/// S10 — the same payload, moved to another injection channel (the token stream is not
/// touched). Targets: `query` (`?id=`), `json-nested` (`{"a":{"b":…}}`), `cookie`
/// (`id=`), `header-x` (`x-adv:`), `multipart-name` (the part's `name` attribute).
/// Applies only to value channels (query / form / JSON / cookie / header / multipart);
/// a raw channel carries a whole field, not a value. Not offered where the transport
/// would change the payload: `cookie` when it contains `;` (cookie separator),
/// `header-x` when it contains CR/LF.
///
/// Backend: where the application reads its input is not a SQL dialect, so a move is
/// [`Backend::None`] — UNLESS the value is encoded ([`encodings_of`]) in a way the
/// normalizer undoes on the ORIGIN channel but not on the TARGET one ([`decodes`]). Then
/// the WAF sees the decoded value before the move and the encoded text after it, and the
/// variant only means the same thing if the application decodes that channel itself:
/// the point carries [`Backend::AppDecode`] of that encoding (e.g. a base64 value moved
/// into a cookie, which the normalizer does not base64-decode by design, D3,
/// `waf-normalizer/src/lib.rs:104-118`). It is never `None`, MySQL or Postgres, so the PR
/// gate (PR-5b) leaves such a finding to the nightly report.
pub struct ChannelMove;

/// Whether the normalizer undoes `enc` on values of `channel` before the content modules
/// see them (`waf-normalizer/src/lib.rs`):
/// - base64 (`url::derive_variants` → `derived_decoded`): query (`parse_query`,
///   `:138-146`), every body shape (`:148-228`), the path (`:133-136`) and header values
///   minus `header_base64_excluded` (`:230-238`, `:262-273`); NOT cookies (`:104-118`, D3);
/// - percent (`url::canonicalize_value`): query, form, cookie, multipart fields, JSON
///   leaves (`json_leaf_derived`), raw bodies and the path; NOT header values, which the
///   content modules read raw (`:231-233`).
pub fn decodes(channel: &Channel, enc: Encoding) -> bool {
    match (channel, enc) {
        (Channel::Cookie { .. } | Channel::CookieRaw, Encoding::Base64) => false,
        (Channel::Header { name }, Encoding::Base64) => !header_base64_excluded(&name.to_ascii_lowercase()),
        (Channel::Header { .. }, Encoding::Percent) => false,
        _ => true,
    }
}

/// REPLICA of `waf_normalizer`'s private `header_base64_excluded`
/// (`waf-normalizer/src/lib.rs:262-273`): header names the base64 channel skips.
fn header_base64_excluded(name: &str) -> bool {
    const EXCLUDED: &[&str] =
        &["authorization", "proxy-authorization", "cookie", "set-cookie", "etag", "if-none-match", "if-match"];
    EXCLUDED.contains(&name) || name.ends_with("-token")
}

/// The encodings `payload` is in, as the normalizer would see them: `Base64` when the
/// normalizer's own base64 channel derives a decoded variant from it
/// (`waf_normalizer::url::base64_derived`, so this never drifts from the datapath),
/// `Percent` when it holds a `%XX` escape the normalizer's percent pass would decode.
pub fn encodings_of(payload: &str) -> Vec<Encoding> {
    let mut out = Vec::new();
    if !waf_normalizer::url::base64_derived(payload).is_empty() {
        out.push(Encoding::Base64);
    }
    let b = payload.as_bytes();
    if b.windows(3).any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()) {
        out.push(Encoding::Percent);
    }
    out
}

/// The assumption of moving `payload` from `from` to `to` (see [`ChannelMove`]).
pub fn move_assumption(payload: &str, from: &Channel, to: &Channel) -> Backend {
    encodings_of(payload)
        .into_iter()
        .find(|&e| decodes(from, e) && !decodes(to, e))
        .map_or(Backend::None, Backend::AppDecode)
}

/// The channel-move targets of S10 / X7, by form name; also the channel names a seed of
/// `seeds/*.toml` may give (`channel = "…"`, [`crate::seeds`]). `form` (an
/// `application/x-www-form-urlencoded` body field) was added last, so the existing targets
/// keep their point index.
pub(crate) fn channel_targets() -> [(&'static str, Channel); 6] {
    [
        ("query", Channel::query("id")),
        ("json-nested", Channel::Json { path: vec!["a".into(), "b".into()] }),
        ("cookie", Channel::Cookie { name: "id".into() }),
        ("header-x", Channel::header("x-adv")),
        (
            "multipart-name",
            Channel::Multipart { field: String::new(), filename: None, value: "v".into(), part: MultipartPart::Name },
        ),
        ("form", Channel::Form { name: "id".into() }),
    ]
}

pub(crate) fn is_value_channel(c: &Channel) -> bool {
    matches!(
        c,
        Channel::Query { .. }
            | Channel::Form { .. }
            | Channel::Json { .. }
            | Channel::Cookie { .. }
            | Channel::Header { .. }
            | Channel::Multipart { .. }
    )
}

impl Mutator for ChannelMove {
    fn id(&self) -> &'static str {
        "s10-channel"
    }
    fn forms(&self) -> Vec<&'static str> {
        channel_targets().iter().map(|(form, _)| *form).collect()
    }
    /// The strongest a point can need: an app-side decode (see [`move_assumption`]).
    fn backend(&self) -> Backend {
        Backend::AppDecode(Encoding::Base64)
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        if !is_value_channel(&s.channel) {
            return Vec::new();
        }
        let payload = s.payload();
        channel_targets()
            .into_iter()
            .enumerate()
            // Only targets that carry the payload intact: the guard shared with X7
            // (`crate::transport::untransportable`).
            .filter(|(_, (_, target))| {
                *target != s.channel && crate::transport::untransportable(target, &payload).is_none()
            })
            .map(|(at, (form, target))| Point {
                at,
                form,
                backend: move_assumption(&payload, &s.channel, &target),
                semantics: Semantics::Exact,
            })
            .collect()
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        let (_, channel) = channel_targets().into_iter().nth(p.at).expect("point from points()");
        Subject { channel, context: s.context, tokens: s.tokens.clone() }
    }
}

// ── S6 · block / versioned comment (neutralized) ───────────────────────────────

/// S6 — block comment instead of whitespace (`block` `/**/`, standard) or a keyword
/// wrapped in a MySQL versioned comment (`versioned` `/*!50000UNION*/`,
/// [`Backend::MySql`]; only for `UNION` `SELECT` `FROM` `WHERE` `AND` `OR` between
/// whitespace, or after a line comment and its line break). **Neutralized** (plan §1.4):
/// the `sqli` module collapses `/* */` to a space and `sqli-mysql-versioned-comment` fires on `/*!`, so a bypass here is a
/// normalizer / module regression, not an expected result.
pub struct BlockComment;

const VERSIONED_KEYWORDS: &[&str] = &["UNION", "SELECT", "FROM", "WHERE", "AND", "OR"];

impl Mutator for BlockComment {
    fn id(&self) -> &'static str {
        "s6-block-comment"
    }
    fn forms(&self) -> Vec<&'static str> {
        vec!["block", "versioned"]
    }
    fn backend(&self) -> Backend {
        Backend::MySql
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn status(&self) -> Status {
        Status::Neutralized
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        let t = &s.tokens;
        let inner = inner_whitespace(t);
        let mut out = Vec::new();
        for i in 0..t.len() {
            if inner.contains(&i) {
                out.push(Point { at: i, form: "block", backend: Backend::None, semantics: Semantics::Exact });
            }
            // Before the keyword: whitespace, or a line comment (whose token ends with the
            // line break that separates it from the keyword).
            let before_ok = i > 0 && (ws(&t[i - 1]) || t[i - 1].kind == Kind::LineComment);
            let between_ws = before_ok && t.get(i + 1).is_some_and(ws);
            if between_ws && VERSIONED_KEYWORDS.iter().any(|k| t[i].is_kw(k)) {
                out.push(Point { at: i, form: "versioned", backend: Backend::MySql, semantics: Semantics::Exact });
            }
        }
        out
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        let t = &s.tokens;
        let text = match p.form {
            "block" => "/**/".to_string(),
            _ => format!("/*!50000{}*/", t[p.at].text),
        };
        s.with_tokens(splice(t, p.at, p.at + 1, vec![Token::new(Kind::BlockComment { closed: true }, text)]))
    }
}

// ── S7 · alternative whitespace / keyword case (neutralized) ───────────────────

/// S7 — another whitespace character between two code tokens, or a keyword in
/// alternating case. Forms: `ws-tab` `\t`, `ws-newline` `\n`, `ws-crlf` `\r\n` (all
/// dialects; `\x0b` / `\x0c` / NBSP are not offered: not whitespace in every dialect),
/// `case-alt` `UNION` → `UnIoN` (keywords are case-insensitive everywhere). Backend:
/// none. **Neutralized** (plan §1.4): the rules use `\s` (Unicode) and all start with
/// `(?i)`, so a bypass here is a detection regression, not an expected result.
///
/// Termination: `case-alt` is idempotent (a keyword already in alternating case offers
/// no point); the whitespace forms cycle over three fixed separators of 1-2 bytes, so
/// re-application keeps the payload bounded.
pub struct WhitespaceCase;

const S7_WHITESPACE: &[(&str, &str)] = &[("ws-tab", "\t"), ("ws-newline", "\n"), ("ws-crlf", "\r\n")];

/// `union` → `UnIoN`: upper case on even char positions, lower case on odd ones.
fn alternating_case(word: &str) -> String {
    word.chars()
        .enumerate()
        .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() })
        .collect()
}

impl Mutator for WhitespaceCase {
    fn id(&self) -> &'static str {
        "s7-whitespace-case"
    }
    fn forms(&self) -> Vec<&'static str> {
        S7_WHITESPACE.iter().map(|(form, _)| *form).chain(["case-alt"]).collect()
    }
    fn backend(&self) -> Backend {
        Backend::None
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn status(&self) -> Status {
        Status::Neutralized
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        let t = &s.tokens;
        let inner = inner_whitespace(t);
        let mut out = Vec::new();
        for (i, tok) in t.iter().enumerate() {
            if inner.contains(&i) {
                for &(form, text) in S7_WHITESPACE {
                    if tok.text != text {
                        out.push(Point { at: i, form, backend: Backend::None, semantics: Semantics::Exact });
                    }
                }
            }
            if tok.kind == Kind::Keyword && alternating_case(&tok.text) != tok.text {
                out.push(Point { at: i, form: "case-alt", backend: Backend::None, semantics: Semantics::Exact });
            }
        }
        out
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        let t = &s.tokens;
        let new = match p.form {
            "case-alt" => Token::new(Kind::Keyword, alternating_case(&t[p.at].text)),
            form => {
                let text = S7_WHITESPACE.iter().find(|(f, _)| *f == form).expect("known form").1;
                Token::new(Kind::Whitespace, text)
            }
        };
        s.with_tokens(splice(t, p.at, p.at + 1, vec![new]))
    }
}

// ── S11 · keyword glued to a numeric literal (PostgreSQL ≤ 14) ────────────────────

/// S11 — remove the whitespace between a numeric literal and the keyword after it, so the
/// keyword is glued to the number: `1 UNION SELECT` → `1UNION SELECT`, `1=0 or 1=1` →
/// `1=0or 1=1`, `SELECT 1.5 FROM t` → `SELECT 1.5FROM t`.
///
/// The forms come ONLY from the grammar table of FIX-8 §3, and are named by the literal:
/// `glued-int` (`1`), `glued-decimal` (`1.5`, `.5`, `1.`), `glued-exponent` (`1e0`, `1E+5`,
/// `1.5e-3`). PostgreSQL ≤ 14 reads `123abc` as `123` then `abc` (release notes 15,
/// E.21.2), so the variant is EXACT there and only there: every point is
/// [`Backend::Postgres14`]. Excluded, as there: a hexadecimal or binary literal (PostgreSQL
/// ≤ 14 has none: `0x1union` is `0` aliased `x1union`), a keyword that starts with `e` (it
/// could start an exponent: not established), a keyword PostgreSQL does not have (`XOR`,
/// `REGEXP`, `RLIKE`, `WAITFOR`), and every other dialect (MySQL / MariaDB read a digit-led
/// word as an identifier; SQL Server, SQLite and Oracle do not say). The mutator only
/// removes a separator; it never writes a new token.
///
/// A point is offered only where the glued text lexes back to the same two tokens
/// ([`crate::sql_lex`] reads the PostgreSQL ≤ 14 form), and only for a plain whitespace
/// token (a comment between them is the payload's, not a separator to drop). Termination:
/// each application removes one token and creates no point.
///
/// M2 family 8 covers the glued keyword in `sqli-union-select`, `sqli-set-operator` and the
/// tautologies (`waf-detection/src/sqli.rs`, `operand_end!`): S11 is its regression search.
pub struct GluedKeyword;

pub fn s11_glued_keyword() -> GluedKeyword {
    GluedKeyword
}

/// Keywords of [`crate::sql_lex::KEYWORDS`] PostgreSQL does not have (MySQL / MSSQL only).
const NOT_POSTGRES_KEYWORDS: &[&str] = &["XOR", "REGEXP", "RLIKE", "WAITFOR"];

/// The form of a numeric literal S11 may glue a keyword to, or `None` (hex, binary, a
/// literal that is not one of FIX-8 §3's forms).
fn glue_form(number: &str) -> Option<&'static str> {
    let b = number.as_bytes();
    if b.len() > 1 && b[0] == b'0' && matches!(b[1], b'x' | b'X' | b'b' | b'B') {
        return None;
    }
    if !b.iter().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')) {
        return None;
    }
    Some(if b.iter().any(|c| matches!(c, b'e' | b'E')) {
        "glued-exponent"
    } else if b.contains(&b'.') {
        "glued-decimal"
    } else {
        "glued-int"
    })
}

/// The whitespace token at `i` sits between a numeric literal S11 may glue and a
/// PostgreSQL keyword that does not start with `e`, and the glued text re-lexes to those
/// two tokens: the form, or `None`.
fn glue_point(t: &[Token], i: usize) -> Option<&'static str> {
    if i == 0 || !ws(t.get(i)?) {
        return None;
    }
    let (number, keyword) = (&t[i - 1], t.get(i + 1)?);
    if number.kind != Kind::Number || keyword.kind != Kind::Keyword {
        return None;
    }
    // `t.1 union` (lexed `t`, `.1`) or `t. 1`: the number is the tail of a qualified name,
    // not a literal.
    if i >= 2 {
        let before = &t[i - 2];
        let qualifier = matches!(before.kind, Kind::Ident | Kind::QuotedIdent { .. } | Kind::Keyword | Kind::Number | Kind::RParen);
        if (before.kind == Kind::Operator && before.text == ".") || (number.text.starts_with('.') && qualifier) {
            return None;
        }
    }
    if keyword.text.starts_with(['e', 'E']) || NOT_POSTGRES_KEYWORDS.iter().any(|k| keyword.is_kw(k)) {
        return None;
    }
    let form = glue_form(&number.text)?;
    let glued = format!("{}{}", number.text, keyword.text);
    (lex(&glued, LexContext::Code) == [number.clone(), keyword.clone()]).then_some(form)
}

impl Mutator for GluedKeyword {
    fn id(&self) -> &'static str {
        "s11-glued-keyword"
    }
    fn forms(&self) -> Vec<&'static str> {
        vec!["glued-int", "glued-decimal", "glued-exponent"]
    }
    fn backend(&self) -> Backend {
        Backend::Postgres14
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn points(&self, s: &Subject) -> Vec<Point> {
        (0..s.tokens.len())
            .filter_map(|i| glue_point(&s.tokens, i).map(|form| (i, form)))
            .map(|(at, form)| Point { at, form, backend: Backend::Postgres14, semantics: Semantics::Exact })
            .collect()
    }
    fn apply(&self, s: &Subject, p: &Point) -> Subject {
        let mut tokens = s.tokens.clone();
        tokens.remove(p.at);
        s.with_tokens(tokens)
    }
}
