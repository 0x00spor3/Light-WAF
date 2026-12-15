// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Minimal SQL lexer for the mutators (plan §2.3, §2.5 option A). NOT a parser: its only
//! job is to give the mutators reliable token boundaries, so a mutation never lands
//! inside a string literal, a quoted identifier or a comment.
//!
//! Guarantees:
//! - **lossless**: every token is a contiguous slice of the input, so
//!   [`render`]`(`[`lex`]`(s, ctx))` is `s` byte for byte, for any input and context;
//! - **atomic quoted regions**: `'…'`, `"…"` (string literals) and `` `…` `` (quoted
//!   identifiers) are single tokens, escapes included; so are comments;
//! - **total**: any byte sequence lexes (unknown characters become [`Kind::Other`]).
//!
//! Dialect choices (documented limits): escapes follow MySQL — a backslash escapes the
//! next character inside `'…'` / `"…"`, and a doubled quote (`''`, `""`, ``` `` ```) is a
//! literal quote. Under standard SQL (Postgres `standard_conforming_strings`) a backslash
//! is literal, so `'a\'` would end one character earlier: the lexer then treats a
//! LONGER region as string, i.e. it is conservative (mutators avoid more text, never
//! less) except in the contrived case of a later quote reopening a string. `"…"` is a
//! string (MySQL default); in ANSI mode it is an identifier — atomic either way. `#` is
//! a line comment (MySQL).
//!
//! `--` starts a line comment whatever follows it (FIX-5 D-4). That is the rule of
//! Postgres, MSSQL, SQLite and Oracle, and the same "superset" opener the detection's
//! line-comment collapse uses (M2 famiglia 5, `waf-detection/src/sqli.rs`). MySQL /
//! MariaDB need `--` followed by whitespace or a control character: there `--x` is NOT a
//! comment, so `1 UNION--x SELECT 1` is a syntax error (and `1--1` is `1 - (-1)`). Reading
//! it as a comment is conservative for the mutators (they avoid more text, never less).
//! It also stops them from treating the line break that ends the comment as a free
//! separator: under the old reading S7 swapped it for a TAB, which put the rest of the
//! line inside the comment in every dialect that has one.
//!
//! A numeric literal ends where its grammar ends, whatever follows: `1union` is `1` then
//! `union`, `1.5or` is `1.5` then `or`, `1e0from` is `1e0` then `from`, and `1.` (a decimal
//! with no fraction digits, standard SQL) is one literal, so `1.union` is `1.` then
//! `union`. That is PostgreSQL ≤ 14's reading of a keyword glued to a number (release notes
//! 15, E.21.2; FIX-8 §3), the one mutator S11 relies on. A letter that can continue the
//! literal stays with it: `1e5` is one number, `1e` is `1` then the word `e` (so `1except`
//! is `1` then `except`, a reading S11 never produces: the `e` could start an exponent).
//! MySQL / MariaDB read `1union` as one identifier instead; the lexer does not model that
//! (the mutators only glue under the PostgreSQL ≤ 14 assumption).
//!
//! A line comment token runs up to AND INCLUDING the `\n` that ends it, so that line
//! break is never a separate whitespace token a mutator could replace or drop. A `\r`
//! before it stays in the comment; Postgres also ends a comment at a lone `\r`, which the
//! lexer still reads as comment (conservative again). A comment at the end of the input
//! has no line break.
//!
//! An injection payload usually STARTS inside the application's string (`' OR 1=1-- -`
//! closes the app's quote) or ends inside it (`' OR 'a'='a` relies on the app's closing
//! quote). [`LexContext`] states where the payload starts. When it is unknown,
//! [`lex_auto`] does NOT guess: it keeps the reading the grammar admits if there is
//! exactly one, otherwise it marks every possibly-quoted region [`Kind::Ambiguous`] (see
//! [`LexContext::Unknown`]). A payload that ends inside a string yields a final
//! `Str { closed: false }`.

use std::fmt;

/// What a token is. Mutators may only act at the boundaries of tokens; the "opaque"
/// kinds ([`Kind::is_opaque`]) are never entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A reserved word of [`KEYWORDS`] (case-insensitive).
    Keyword,
    /// Any other word, or a `@var` / `@@sysvar`.
    Ident,
    /// Integer, decimal (`1.5`, `.5`, `1.`), scientific, `0x…` hex or `0b…` binary literal.
    Number,
    /// `'…'` or `"…"`; `closed = false` when the input ends inside it.
    Str { closed: bool },
    /// `` `…` ``; `closed = false` when the input ends inside it.
    QuotedIdent { closed: bool },
    /// The END of the application's string the payload starts in (context
    /// [`LexContext::InSingle`] / [`LexContext::InDouble`]): everything up to and
    /// including the closing quote, or the whole input if it never closes.
    StrTail { closed: bool },
    /// Operator or punctuation other than the kinds below (`=`, `<>`, `||`, `.`, …).
    Operator,
    LParen,
    RParen,
    Comma,
    Semicolon,
    /// A run of whitespace (Unicode `char::is_whitespace`).
    Whitespace,
    /// `#…` or `--…` up to and including the `\n` that ends it (none at the end of the
    /// input).
    LineComment,
    /// `/* … */` (also MySQL versioned `/*! … */`); `closed = false` when unterminated.
    BlockComment { closed: bool },
    /// Any other single character.
    Other,
    /// Context [`LexContext::Unknown`] only: a region that is a string, a quoted
    /// identifier or a comment in AT LEAST ONE possible reading of the payload. Opaque
    /// and atomic; a mutator never acts inside it nor relies on where it ends.
    Ambiguous,
}

impl Kind {
    /// Regions a mutator must never enter or split.
    pub fn is_opaque(self) -> bool {
        matches!(
            self,
            Kind::Str { .. }
                | Kind::QuotedIdent { .. }
                | Kind::StrTail { .. }
                | Kind::LineComment
                | Kind::BlockComment { .. }
                | Kind::Ambiguous
        )
    }

    /// Whitespace or a comment: a token separator.
    pub fn is_separator(self) -> bool {
        matches!(self, Kind::Whitespace | Kind::LineComment | Kind::BlockComment { .. })
    }

    /// A region the input ends inside of.
    pub fn is_unterminated(self) -> bool {
        matches!(
            self,
            Kind::Str { closed: false }
                | Kind::QuotedIdent { closed: false }
                | Kind::StrTail { closed: false }
                | Kind::BlockComment { closed: false }
        )
    }
}

/// One token: its kind and its exact text (a slice of the input, owned so mutators can
/// splice new tokens in).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: Kind,
    pub text: String,
}

impl Token {
    pub fn new(kind: Kind, text: impl Into<String>) -> Self {
        Self { kind, text: text.into() }
    }

    /// Keyword equal (case-insensitively) to `kw` (given in upper case).
    pub fn is_kw(&self, kw: &str) -> bool {
        self.kind == Kind::Keyword && self.text.eq_ignore_ascii_case(kw)
    }
}

/// Where the payload starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexContext {
    /// SQL code (numeric context: `… WHERE id = {p}`).
    Code,
    /// Inside a single-quoted string (`… WHERE name = '{p}'`).
    InSingle,
    /// Inside a double-quoted string (`… WHERE name = "{p}"`).
    InDouble,
    /// Not known (an imported corpus case): resolved by [`lex_auto`] — the reading the
    /// grammar admits when there is exactly one, otherwise a conservative consensus where
    /// only what is code in EVERY possible reading stays mutable.
    Unknown,
}

impl LexContext {
    /// From a seed's `context` field (plan §2.10); `None` when it does not say.
    pub fn from_seed_context(context: &str) -> Option<Self> {
        match context {
            "numeric" | "order-by" => Some(LexContext::Code),
            "string-single" => Some(LexContext::InSingle),
            "string-double" => Some(LexContext::InDouble),
            _ => None,
        }
    }
}

impl fmt::Display for LexContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LexContext::Code => "code",
            LexContext::InSingle => "in-single",
            LexContext::InDouble => "in-double",
            LexContext::Unknown => "unknown",
        })
    }
}

/// Reserved words the mutators reason about (upper case). Everything else is an `Ident`.
pub const KEYWORDS: &[&str] = &[
    "ALL", "AND", "AS", "BETWEEN", "BY", "CALL", "CASE", "DELETE", "DISTINCT", "DROP", "ELSE",
    "END", "EXCEPT", "EXEC", "EXECUTE", "EXISTS", "FALSE", "FROM", "GROUP", "HAVING", "IN",
    "INSERT", "INTERSECT", "INTO", "IS", "LIKE", "LIMIT", "NOT", "NULL", "OFFSET", "OR",
    "ORDER", "REGEXP", "RLIKE", "ROW", "SELECT", "SET", "TABLE", "THEN", "TRUE", "TRUNCATE",
    "UNION", "UPDATE", "VALUES", "WAITFOR", "WHEN", "WHERE", "XOR",
];

const MULTI_OPS: &[&str] = &["<=>", "->>", "<=", ">=", "<>", "!=", "||", "&&", ":=", "::", "->"];

/// Concatenate the tokens' text (the inverse of [`lex`]).
pub fn render(tokens: &[Token]) -> String {
    tokens.iter().map(|t| t.text.as_str()).collect()
}

/// Lex a payload whose context is unknown, WITHOUT guessing a quoting state.
///
/// Each concrete context is kept only if the payload is grammatically possible in it
/// ([`plausible`]). Exactly one possible reading → that context and its tokens (the
/// grammar decides, not a heuristic). Several, or none → [`LexContext::Unknown`] and a
/// consensus stream: every byte that is a string, quoted identifier or comment in at
/// least one candidate reading (the possible ones; all three when none is possible) is
/// folded into [`Kind::Ambiguous`] tokens, and only what is code in EVERY candidate
/// reading stays as ordinary tokens. Mutators therefore get application points only
/// between certain tokens, outside any region that could be the application's string.
/// Lossless like [`lex`].
pub fn lex_auto(src: &str) -> (LexContext, Vec<Token>) {
    let readings: Vec<(LexContext, Vec<Token>)> = [LexContext::Code, LexContext::InSingle, LexContext::InDouble]
        .into_iter()
        .map(|ctx| (ctx, lex(src, ctx)))
        .collect();
    let possible: Vec<&(LexContext, Vec<Token>)> = readings.iter().filter(|(ctx, t)| plausible(t, *ctx)).collect();
    if let [(ctx, tokens)] = possible.as_slice() {
        return (*ctx, tokens.clone());
    }
    let candidates: Vec<&Vec<Token>> = if possible.is_empty() {
        readings.iter().map(|(_, t)| t).collect()
    } else {
        possible.iter().map(|(_, t)| t).collect()
    };
    (LexContext::Unknown, consensus(src, &candidates))
}

/// Whether `tokens` (the payload lexed in `ctx`) is a grammatically possible injection
/// in that context:
/// - it leaves the application's string: `Code` needs a code token; a string context
///   needs the application's string closed and something after it (`admin'--` is an
///   injection made only of a comment). One that never leaves the string is not one;
/// - nothing is left unterminated, except a final open string with the SAME quote as
///   the application's (`InSingle`: `'`, `InDouble`: `"`), which the application closes;
/// - in a string context the payload must leave the application's closing quote
///   harmless: it ends in a line comment (`-- -`, `#`) or inside that final open string.
///   `Code` adds no quote, so it needs nothing open at the end.
pub fn plausible(tokens: &[Token], ctx: LexContext) -> bool {
    let app_quote = match ctx {
        LexContext::Code => None,
        LexContext::InSingle => Some('\''),
        LexContext::InDouble => Some('"'),
        LexContext::Unknown => return false,
    };
    let leaves_string = match app_quote {
        None => tokens.iter().any(|t| !t.kind.is_opaque() && t.kind != Kind::Whitespace),
        Some(_) => {
            tokens.first().is_some_and(|t| t.kind == Kind::StrTail { closed: true })
                && tokens.iter().skip(1).any(|t| t.kind != Kind::Whitespace)
        }
    };
    if !leaves_string {
        return false;
    }
    let last = tokens.iter().rposition(|t| t.kind != Kind::Whitespace);
    for (i, t) in tokens.iter().enumerate() {
        if t.kind == (Kind::Str { closed: false }) {
            let final_matching = Some(i) == last && t.text.starts_with(app_quote.unwrap_or('\0'));
            if !final_matching {
                return false;
            }
        } else if t.kind.is_unterminated() {
            return false;
        }
    }
    match app_quote {
        None => true,
        Some(_) => last.is_some_and(|i| matches!(tokens[i].kind, Kind::LineComment | Kind::Str { closed: false })),
    }
}

/// Fold every byte that is opaque in at least one candidate reading into
/// [`Kind::Ambiguous`] tokens; keep the first reading's tokens that are code in all of
/// them. Lossless: the output covers the input exactly.
fn consensus(src: &str, readings: &[&Vec<Token>]) -> Vec<Token> {
    let mut maybe_quoted = vec![false; src.len()];
    for reading in readings {
        let mut at = 0;
        for t in reading.iter() {
            if t.kind.is_opaque() {
                maybe_quoted[at..at + t.text.len()].fill(true);
            }
            at += t.text.len();
        }
    }
    let mut out: Vec<Token> = Vec::new();
    let mut at = 0;
    for t in readings[0].iter() {
        let len = t.text.len();
        if maybe_quoted[at..at + len].contains(&true) {
            match out.last_mut() {
                Some(last) if last.kind == Kind::Ambiguous => last.text.push_str(&t.text),
                _ => out.push(Token::new(Kind::Ambiguous, t.text.clone())),
            }
        } else {
            out.push(t.clone());
        }
        at += len;
    }
    out
}

/// Lex `src` starting in `ctx`. Total and lossless (see the module docs).
pub fn lex(src: &str, ctx: LexContext) -> Vec<Token> {
    if ctx == LexContext::Unknown {
        return lex_auto(src).1;
    }
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let open = match ctx {
        LexContext::Code => None,
        LexContext::InSingle => Some(b'\''),
        LexContext::InDouble => Some(b'"'),
        LexContext::Unknown => unreachable!("resolved above"),
    };
    if let Some(q) = open {
        if !src.is_empty() {
            let (end, closed) = scan_quoted(b, 0, q);
            out.push(Token::new(Kind::StrTail { closed }, &src[..end]));
            i = end;
        }
    }
    while i < b.len() {
        let c = b[i];
        let rest = &src[i..];
        let ch = rest.chars().next().expect("char boundary");
        let (kind, end) = if ch.is_whitespace() {
            let len: usize = rest.chars().take_while(|c| c.is_whitespace()).map(char::len_utf8).sum();
            (Kind::Whitespace, i + len)
        } else if c == b'#' || (c == b'-' && b.get(i + 1) == Some(&b'-')) {
            (Kind::LineComment, i + rest.find('\n').map_or(rest.len(), |nl| nl + 1))
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            match src[i + 2..].find("*/") {
                Some(rel) => (Kind::BlockComment { closed: true }, i + 2 + rel + 2),
                None => (Kind::BlockComment { closed: false }, b.len()),
            }
        } else if c == b'\'' || c == b'"' {
            let (end, closed) = scan_quoted(b, i + 1, c);
            (Kind::Str { closed }, end)
        } else if c == b'`' {
            let (end, closed) = scan_quoted(b, i + 1, c);
            (Kind::QuotedIdent { closed }, end)
        } else if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            (Kind::Number, scan_number(b, i))
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let end = scan_word(b, i);
            let word = &src[i..end];
            let kind = if KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(word)) { Kind::Keyword } else { Kind::Ident };
            (kind, end)
        } else if c == b'@' {
            let at = if b.get(i + 1) == Some(&b'@') { i + 2 } else { i + 1 };
            if b.get(at).is_some_and(|&x| x.is_ascii_alphanumeric() || x == b'_') {
                (Kind::Ident, scan_word(b, at))
            } else {
                (Kind::Operator, i + 1)
            }
        } else {
            match c {
                b'(' => (Kind::LParen, i + 1),
                b')' => (Kind::RParen, i + 1),
                b',' => (Kind::Comma, i + 1),
                b';' => (Kind::Semicolon, i + 1),
                b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^'
                | b'~' | b'.' | b':' | b'?' => {
                    let len = MULTI_OPS.iter().find(|op| rest.starts_with(*op)).map_or(1, |op| op.len());
                    (Kind::Operator, i + len)
                }
                _ => (Kind::Other, i + ch.len_utf8()),
            }
        };
        out.push(Token::new(kind, &src[i..end]));
        i = end;
    }
    out
}

/// From `start` (just after the opening quote `q`), the index just after the closing
/// quote and `true`, or `(len, false)` if the input ends first. A backslash escapes the
/// next byte (not inside backticks); a doubled quote is a literal quote.
fn scan_quoted(b: &[u8], start: usize, q: u8) -> (usize, bool) {
    let mut j = start;
    while j < b.len() {
        if b[j] == b'\\' && q != b'`' {
            j += 2;
            continue;
        }
        if b[j] == q {
            if b.get(j + 1) == Some(&q) {
                j += 2;
                continue;
            }
            return (j + 1, true);
        }
        j += 1;
    }
    // A trailing backslash may have stepped past the end; any end is a char boundary
    // because only ASCII bytes are compared and the final index is the input length.
    (b.len(), false)
}

fn scan_word(b: &[u8], start: usize) -> usize {
    let mut j = start;
    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'$') {
        j += 1;
    }
    j
}

fn scan_number(b: &[u8], start: usize) -> usize {
    let digits = |mut j: usize, ok: fn(&u8) -> bool| {
        while j < b.len() && ok(&b[j]) {
            j += 1;
        }
        j
    };
    if b[start] == b'0' && matches!(b.get(start + 1), Some(b'x' | b'X')) {
        let end = digits(start + 2, u8::is_ascii_hexdigit);
        if end > start + 2 {
            return end;
        }
    }
    if b[start] == b'0' && matches!(b.get(start + 1), Some(b'b' | b'B')) {
        let end = digits(start + 2, |x| *x == b'0' || *x == b'1');
        if end > start + 2 && !b.get(end).is_some_and(u8::is_ascii_alphanumeric) {
            return end;
        }
    }
    let mut j = digits(start, u8::is_ascii_digit);
    if b.get(j) == Some(&b'.') && b.get(j + 1).is_some_and(u8::is_ascii_digit) {
        j = digits(j + 1, u8::is_ascii_digit);
    } else if b.get(j) == Some(&b'.') && j > start {
        // `1.`: a decimal with no fraction digits (standard SQL, every dialect).
        j += 1;
    }
    if matches!(b.get(j), Some(b'e' | b'E')) {
        let k = if matches!(b.get(j + 1), Some(b'+' | b'-')) { j + 2 } else { j + 1 };
        if b.get(k).is_some_and(u8::is_ascii_digit) {
            j = digits(k, u8::is_ascii_digit);
        }
    }
    j
}

/// The inner text of a closed `'…'` / `"…"` literal (doubled quotes and backslash
/// escapes resolved) — for the tautology evaluation of the S4 mutator. `None` for
/// anything else.
pub fn string_value(t: &Token) -> Option<String> {
    let open = match t.kind {
        Kind::Str { closed: true } => true,
        Kind::Str { closed: false } => false,
        _ => return None,
    };
    let q = t.text.chars().next()?;
    let inner = if open { &t.text[1..t.text.len() - 1] } else { &t.text[1..] };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else if c == q && chars.peek() == Some(&q) {
            out.push(q);
            chars.next();
        } else {
            out.push(c);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(s: &str, ctx: LexContext) -> Vec<(Kind, &str)> {
        // Leak-free helper: map to (&'static) by re-slicing the input.
        let toks = lex(s, ctx);
        let mut at = 0;
        toks.iter()
            .map(|t| {
                let r = (t.kind, &s[at..at + t.text.len()]);
                at += t.text.len();
                r
            })
            .collect()
    }

    #[test]
    fn basic_tokens() {
        use Kind::*;
        assert_eq!(
            kinds("1 UNION SELECT a,@@version FROM t-- -", LexContext::Code),
            vec![
                (Number, "1"), (Whitespace, " "), (Keyword, "UNION"), (Whitespace, " "),
                (Keyword, "SELECT"), (Whitespace, " "), (Ident, "a"), (Comma, ","),
                (Ident, "@@version"), (Whitespace, " "), (Keyword, "FROM"), (Whitespace, " "),
                (Ident, "t"), (LineComment, "-- -"),
            ]
        );
    }

    #[test]
    fn quoted_regions_are_atomic_with_escapes() {
        use Kind::*;
        assert_eq!(
            kinds(r#"'it''s \' union' "a""b" `x``y` 'open"#, LexContext::Code),
            vec![
                (Str { closed: true }, r"'it''s \' union'"), (Whitespace, " "),
                (Str { closed: true }, r#""a""b""#), (Whitespace, " "),
                (QuotedIdent { closed: true }, "`x``y`"), (Whitespace, " "),
                (Str { closed: false }, "'open"),
            ]
        );
    }

    #[test]
    fn string_context_tail() {
        use Kind::*;
        assert_eq!(
            kinds("admin' OR 'a'='a", LexContext::InSingle),
            vec![
                (StrTail { closed: true }, "admin'"), (Whitespace, " "), (Keyword, "OR"),
                (Whitespace, " "), (Str { closed: true }, "'a'"), (Operator, "="),
                (Str { closed: false }, "'a"),
            ]
        );
        // Exactly one grammatically possible reading: the grammar decides.
        assert_eq!(lex_auto("' OR 1=1-- -").0, LexContext::InSingle);
        assert_eq!(lex_auto("1 OR 1=1").0, LexContext::Code);
        assert_eq!(lex_auto("admin'--").0, LexContext::InSingle);
        // `Code` also closes everything here (`' OR '` · ab · `'='` · ab): ambiguous.
        assert_eq!(lex_auto("' OR 'ab'='ab").0, LexContext::Unknown);
    }

    #[test]
    fn plausibility_rules() {
        let p = |s: &str, ctx| plausible(&lex(s, ctx), ctx);
        assert!(p("1 OR 1=1", LexContext::Code));
        assert!(!p("1 OR 'a", LexContext::Code), "Code adds no closing quote");
        assert!(p("' OR 'a'='a", LexContext::InSingle), "ends in the app's string");
        assert!(p("' OR 1=1-- -", LexContext::InSingle), "comment neutralises the app's quote");
        assert!(!p("' OR 1=1", LexContext::InSingle), "app quote left dangling: `1=1'`");
        assert!(!p("' OR \"a", LexContext::InSingle), "final open string with the wrong quote");
        assert!(!p("plain text", LexContext::InSingle), "never leaves the app's string");
        assert!(p("admin'--", LexContext::InSingle), "comment-only injection");
        assert!(!p("-- x", LexContext::Code), "no code at all");
        assert!(!p("1 /* open", LexContext::Code));
    }

    #[test]
    fn ambiguous_context_keeps_only_code_common_to_every_reading() {
        // Readable as Code (a string literal 'union select from') AND as InSingle (`union
        // select from` as code between the app's string and a final open string). The old
        // keyword-count heuristic picked InSingle; now every possibly-quoted byte is opaque.
        let src = "1 AND name='union select from' OR 1=1";
        let (ctx, tokens) = lex_auto(src);
        assert_eq!(ctx, LexContext::Unknown);
        assert_eq!(render(&tokens), src);
        assert!(tokens.iter().all(|t| t.kind == Kind::Ambiguous || t.kind == Kind::Whitespace || !t.text.to_ascii_lowercase().contains("union")));
        assert!(tokens.iter().any(|t| t.kind == Kind::Ambiguous && t.text.contains("union select from")));
        // Code vs InSingle ambiguity: the two readings' strings alternate and cover
        // everything after the first quote, so nothing is left to mutate there.
        let (ctx, tokens) = lex_auto("' OR 'ab'='ab");
        assert_eq!(ctx, LexContext::Unknown);
        assert!(tokens.iter().all(|t| t.kind == Kind::Ambiguous), "{tokens:?}");
        // No possible reading at all: consensus over the three readings.
        assert_eq!(lex_auto("' OR 1=1").0, LexContext::Unknown);
        assert!(lex_auto("' OR 1=1").1.iter().all(|t| t.kind == Kind::Ambiguous));
    }

    #[test]
    fn comments_and_operators() {
        use Kind::*;
        assert_eq!(
            kinds("a #c\n/*!50000x*/<=>||/*", LexContext::Code),
            vec![
                (Ident, "a"), (Whitespace, " "), (LineComment, "#c\n"),
                (BlockComment { closed: true }, "/*!50000x*/"), (Operator, "<=>"), (Operator, "||"),
                (BlockComment { closed: false }, "/*"),
            ]
        );
    }

    /// FIX-5 D-4: `--` opens a line comment whatever follows (Postgres / MSSQL / SQLite /
    /// Oracle; in MySQL `--x` is a syntax error), and the `\n` that ends a line comment
    /// belongs to its token, never to a separate whitespace token.
    #[test]
    fn dash_dash_is_a_comment_with_any_next_char_and_owns_its_newline() {
        use Kind::*;
        assert_eq!(
            kinds("1 UNION--x\nSELECT 1", LexContext::Code),
            vec![
                (Number, "1"), (Whitespace, " "), (Keyword, "UNION"), (LineComment, "--x\n"),
                (Keyword, "SELECT"), (Whitespace, " "), (Number, "1"),
            ]
        );
        assert_eq!(kinds("a--b", LexContext::Code), vec![(Ident, "a"), (LineComment, "--b")]);
        assert_eq!(kinds("1--1", LexContext::Code), vec![(Number, "1"), (LineComment, "--1")]);
        assert_eq!(kinds("x--", LexContext::Code), vec![(Ident, "x"), (LineComment, "--")]);
        // CRLF: the `\r` stays in the comment, the `\n` closes it; what follows is code.
        assert_eq!(
            kinds("#a\r\n\tOR 1", LexContext::Code),
            vec![(LineComment, "#a\r\n"), (Whitespace, "\t"), (Keyword, "OR"), (Whitespace, " "), (Number, "1")]
        );
        // A single `-` is still an operator.
        assert_eq!(kinds("1-x", LexContext::Code), vec![(Number, "1"), (Operator, "-"), (Ident, "x")]);
    }

    #[test]
    fn numbers() {
        use Kind::*;
        assert_eq!(
            kinds("0x7e 1.0e1 .5 0b101 9648*7799 2e", LexContext::Code),
            vec![
                (Number, "0x7e"), (Whitespace, " "), (Number, "1.0e1"), (Whitespace, " "),
                (Number, ".5"), (Whitespace, " "), (Number, "0b101"), (Whitespace, " "),
                (Number, "9648"), (Operator, "*"), (Number, "7799"), (Whitespace, " "),
                (Number, "2"), (Ident, "e"),
            ]
        );
        // `1.` is one literal (SKELETON_VERSION 3); a dot after a word is still an operator.
        assert_eq!(
            kinds("1. t.c 1.e5", LexContext::Code),
            vec![
                (Number, "1."), (Whitespace, " "), (Ident, "t"), (Operator, "."), (Ident, "c"),
                (Whitespace, " "), (Number, "1.e5"),
            ]
        );
    }

    /// A keyword glued to a numeric literal is the literal then the keyword (PostgreSQL ≤
    /// 14's reading, FIX-8 §3), for every form S11 produces; `e…` after a number and a hex
    /// literal are not such forms.
    #[test]
    fn keyword_glued_to_a_number() {
        use Kind::*;
        for (src, number, keyword) in [
            ("1union", "1", "union"), ("1.5or", "1.5", "or"), (".5UNION", ".5", "UNION"),
            ("1.union", "1.", "union"), ("1e0from", "1e0", "from"), ("1E+5union", "1E+5", "union"),
            ("1.5e-3and", "1.5e-3", "and"), ("0between", "0", "between"), ("0BY", "0", "BY"),
        ] {
            assert_eq!(kinds(src, LexContext::Code), vec![(Number, number), (Keyword, keyword)], "{src}");
        }
        assert_eq!(kinds("1except", LexContext::Code), vec![(Number, "1"), (Keyword, "except")]);
        assert_eq!(kinds("1eunion", LexContext::Code), vec![(Number, "1"), (Ident, "eunion")]);
        assert_eq!(kinds("0x1union", LexContext::Code), vec![(Number, "0x1"), (Keyword, "union")]);
    }

    #[test]
    fn string_values() {
        let v = |s: &str| string_value(&lex(s, LexContext::Code)[0]);
        assert_eq!(v("'ab'"), Some("ab".into()));
        assert_eq!(v(r"'a''b\'c'"), Some("a'b'c".into()));
        assert_eq!(v("'open"), Some("open".into()));
        assert_eq!(v("1"), None);
    }

    #[test]
    fn lossless_on_awkward_inputs() {
        for s in ["", "'", "\\", "'\\", "/*", "--", "é'ü\\", "\u{1F600}'x", "a\u{a0}b", "@", "@@", "`", "\"\\\""] {
            for ctx in [LexContext::Code, LexContext::InSingle, LexContext::InDouble] {
                assert_eq!(render(&lex(s, ctx)), s, "{s:?} {ctx}");
            }
        }
    }
}
