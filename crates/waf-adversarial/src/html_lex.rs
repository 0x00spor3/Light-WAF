// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Minimal HTML lexer for the XSS mutators (plan §2.3, §2.5 option A). NOT a parser: its
//! only job is to give the mutators reliable token boundaries, so a mutation never lands
//! inside the application's attribute value, inside a comment, or in the raw text of a
//! `<script>` element.
//!
//! Guarantees (the same three the SQL lexer gives, [`crate::sql_lex`]):
//! - **lossless**: every token is a contiguous slice of the input, so
//!   [`render`]`(`[`lex`]`(s, ctx))` is `s` byte for byte, for any input and context;
//! - **atomic opaque regions**: an attribute value (`"…"`, `'…'`, unquoted), a comment
//!   (`<!-- … -->`), and the raw text content of `<script>` are single tokens; a mutator
//!   never enters or splits them;
//! - **total**: any byte sequence lexes (stray bytes become [`Kind::Other`] / text).
//!
//! HTML5 tokenizer choices that matter to the mutators (documented simplifications):
//! - a start tag is `<` + a tag name, then an attribute list; the name runs to the first
//!   ASCII whitespace, `/` or `>` (HTML5 tag-name state). We additionally require the
//!   first name char to be ASCII alpha for `<` to start a tag; otherwise `<` is text (the
//!   HTML5 data-state rule);
//! - an attribute name runs to whitespace, `/`, `>` or `=` (attribute-name state);
//! - an **unquoted** attribute value ends at ASCII whitespace or `>` — `/` is PART of it
//!   (so `src=x/` keeps the `/`), which is why `<svg/onload=…>` splits on the `/` BEFORE
//!   a value but `<img src=x onerror=…>` needs real whitespace (X4);
//! - ASCII form feed `\x0c` and the other ASCII whitespace end an unquoted value and
//!   separate attributes (`<img src=x\x0conerror=…>`, X4);
//! - a quoted value runs to the matching quote; if the input ends first the value is
//!   `closed: false` (the unterminated-quote divergence X1 relies on);
//! - `/>` is a `/` (slash) token then a `>` (tag-end) token;
//! - `<script …>` switches to the raw-text state: everything up to a case-insensitive
//!   `</script` is one [`Kind::ScriptText`] token. Only `script` is treated this way
//!   (not `style`/`textarea`/`title`): the mutators target script content only.
//! - HTML entities (`&name;`, `&#NN;`, `&#xHH;`) are their own tokens wherever they
//!   appear in text; INSIDE an attribute value the whole value stays one opaque token (an
//!   entity there is the browser's business, surfaced by the JS/URL view [`js_view`]).
//!
//! Like the SQL lexer, an injection payload usually starts inside the application's
//! markup: in its HTML body ([`LexContext::HtmlBody`]), inside one of its attribute
//! values ([`LexContext::AttrDq`] / [`LexContext::AttrSq`] / [`LexContext::AttrUnq`]), or
//! as a URL attribute value reflected verbatim ([`LexContext::Url`]). When the context is
//! unknown (an imported corpus case) [`lex_auto`] does NOT guess: it keeps the reading
//! the grammar admits if there is exactly one, otherwise it folds every region that could
//! be the application's attribute value / comment / script text into [`Kind::Ambiguous`]
//! tokens (the conservative consensus, as in PR-3).
//!
//! **Plausibility of an attribute context: the HTML5 parse-error rule (PR-6b).** A reading
//! in which the payload starts inside the application's attribute value is plausible only
//! if the payload leaves that value without the HTML5 tokenizer reporting a parse error AT
//! THAT TRANSITION ([`breakout_parse_error`], with the spec's error names, WHATWG HTML
//! §13.2.5). The rule is about the grammar, not the payload's intent: a browser would
//! still recover from such an error, but a reading that needs the tokenizer's error
//! RECOVERY to get out of the application's value is not a grammatical injection in that
//! context. PR-6a applied it to a `<` inside an unquoted value; PR-6b uses every error the
//! tokenizer defines at that point:
//! - after the application's closing quote, anything but whitespace, `/` or `>`
//!   (`missing-whitespace-between-attributes`), or a `/` not followed by `>`
//!   (`unexpected-solidus-in-tag`);
//! - inside an unquoted value, a quote, `<`, `=` or a backtick
//!   (`unexpected-character-in-unquoted-attribute-value`), or an empty value before `>`
//!   (`missing-attribute-value`);
//! - in the first attribute the payload injects, a quote or `<` in the name
//!   (`unexpected-character-in-attribute-name`) or a name starting with `=`
//!   (`unexpected-equals-sign-before-attribute-name`).
//!
//! Also part of the grammar, not a guess: in `attr-unq` the application wrote `attr=`, so
//! the tokenizer is in the before-attribute-value state, where leading whitespace is
//! skipped (it cannot break out) and a leading quote starts a quoted value.
//!
//! Consequences, by design: a reading rejected this way is not replaced by a guess. If no
//! reading is left the result is [`LexContext::Unknown`] (a value such as an assignment
//! that only "breaks out" of a single-quoted value with a missing-whitespace error); if
//! exactly one is left, the grammar decides (a full tag with a quoted value, whose quoted
//! attribute readings all need a missing-whitespace error, resolves to `html-body`; the
//! pinned list is in `tests/xss_coverage.rs`). Errors further inside the payload's own
//! markup are not considered: they do not decide WHERE the payload sits.

use std::fmt;

/// What an HTML token is. Mutators may only act at the boundaries of tokens; the
/// "opaque" kinds ([`Kind::is_opaque`]) are never entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Character data between tags (data state). May spell markup characters that are
    /// not a tag (`a < b`), kept verbatim.
    Text,
    /// `<name` — the `<` and the tag name of a start tag (the attribute list follows as
    /// separate tokens).
    TagOpen,
    /// `</name>` — a whole end tag.
    TagClose,
    /// A run of ASCII whitespace separating attributes inside a tag.
    TagWhitespace,
    /// The name of an attribute.
    AttrName,
    /// `=` between an attribute name and its value.
    Eq,
    /// `"…"` attribute value (quotes included); `closed = false` when the input ends
    /// inside it.
    AttrValueDq { closed: bool },
    /// `'…'` attribute value; `closed = false` when the input ends inside it.
    AttrValueSq { closed: bool },
    /// An unquoted attribute value (ends at whitespace or `>`).
    AttrValueUnq,
    /// The END of the application's attribute value the payload starts in (context
    /// [`LexContext::AttrDq`] / [`LexContext::AttrSq`] / [`LexContext::AttrUnq`]):
    /// everything up to and including the closing quote (or the first whitespace / `>`
    /// for the unquoted context), or the whole input if it never closes.
    AttrValueTail { closed: bool },
    /// `>` or, as a separate token, the `/` of `/>` (see [`Kind::Slash`]).
    TagEnd,
    /// `/` inside a tag (self-closing solidus or an attribute separator, `<svg/onload`).
    Slash,
    /// `<!-- … -->`; `closed = false` when unterminated.
    Comment { closed: bool },
    /// The raw text content of a `<script>` element (up to `</script`).
    ScriptText,
    /// `&name;` / `&#NN;` / `&#xHH;` in text.
    Entity,
    /// Any other single character (a stray `<` that does not start a tag, `=` in text…).
    Other,
    /// Context [`LexContext::Unknown`] only: a region that is an attribute value, a
    /// comment or script text in AT LEAST ONE possible reading. Opaque and atomic.
    Ambiguous,
}

impl Kind {
    /// Regions a mutator must never enter or split.
    pub fn is_opaque(self) -> bool {
        matches!(
            self,
            Kind::AttrValueDq { .. }
                | Kind::AttrValueSq { .. }
                | Kind::AttrValueUnq
                | Kind::AttrValueTail { .. }
                | Kind::Comment { .. }
                | Kind::ScriptText
                | Kind::Ambiguous
        )
    }

    /// A region the input ends inside of.
    pub fn is_unterminated(self) -> bool {
        matches!(
            self,
            Kind::AttrValueDq { closed: false }
                | Kind::AttrValueSq { closed: false }
                | Kind::AttrValueTail { closed: false }
                | Kind::Comment { closed: false }
        )
    }

    /// True for the attribute-value kinds (quoted, unquoted, or the app's tail).
    pub fn is_attr_value(self) -> bool {
        matches!(
            self,
            Kind::AttrValueDq { .. } | Kind::AttrValueSq { .. } | Kind::AttrValueUnq | Kind::AttrValueTail { .. }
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

    /// The tag name of a [`Kind::TagOpen`] token (`<SvG` → `svg`), lower-cased.
    pub fn tag_name(&self) -> Option<String> {
        (self.kind == Kind::TagOpen).then(|| self.text[1..].to_ascii_lowercase())
    }
}

/// Where the payload starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexContext {
    /// HTML character data (`… <div>{p}</div> …`): the payload is markup/text.
    HtmlBody,
    /// Inside a double-quoted attribute value (`<tag attr="{p}">`): the payload breaks
    /// out by closing the `"`.
    AttrDq,
    /// Inside a single-quoted attribute value (`<tag attr='{p}'>`).
    AttrSq,
    /// Inside an unquoted attribute value (`<tag attr={p}>`): the payload breaks out with
    /// whitespace.
    AttrUnq,
    /// A URL attribute value reflected verbatim (`<a href="{p}">`, or a `?url={p}`
    /// parameter): the payload IS a URL, so a `javascript:` scheme at its start executes.
    /// Lexed as data; the scheme/JS view ([`js_view`]) reads the value.
    Url,
    /// Not known (an imported corpus case): resolved by [`lex_auto`].
    Unknown,
}

impl LexContext {
    /// From a seed's `context` field (plan §2.10); `None` when it does not name an XSS
    /// context.
    pub fn from_seed_context(context: &str) -> Option<Self> {
        match context {
            "html-body" => Some(LexContext::HtmlBody),
            "attr-dq" => Some(LexContext::AttrDq),
            "attr-sq" => Some(LexContext::AttrSq),
            "attr-unq" => Some(LexContext::AttrUnq),
            "url" => Some(LexContext::Url),
            _ => None,
        }
    }

    /// The quote a payload in this attribute context must close to break out.
    fn app_quote(self) -> Option<u8> {
        match self {
            LexContext::AttrDq => Some(b'"'),
            LexContext::AttrSq => Some(b'\''),
            _ => None,
        }
    }
}

impl fmt::Display for LexContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LexContext::HtmlBody => "html-body",
            LexContext::AttrDq => "attr-dq",
            LexContext::AttrSq => "attr-sq",
            LexContext::AttrUnq => "attr-unq",
            LexContext::Url => "url",
            LexContext::Unknown => "unknown",
        })
    }
}

/// Rule (d) for HTML (PR-6b), the precise form of PR-3's "no new unterminated region":
/// does the payload END inside a region it opened itself? An unterminated quoted value or
/// comment always runs to the end of the input in this lexer, so "open at the end" is a
/// property of the LAST token. Two endings are admitted by the application's context and
/// do not count: the application's own value tail that the payload never leaves
/// ([`Kind::AttrValueTail`] `closed: false`), and, in `attr-dq` / `attr-sq`, a final
/// quoted value with the application's own quote (the application's closing quote closes
/// it).
///
/// The rule a mutation or a reduction must respect is `ends_open(after) ⇒
/// ends_open(before)`: it may not leave open at the end a region that was not, but it MAY
/// open and close a region inside the payload (a quoted filler value holding `>`, a quote
/// that the tokenizer keeps inside a name or an unquoted value) — what the tokenizer
/// divergence forms of X1 do. For SQL the PR-3 count rule is unchanged.
pub fn ends_open(tokens: &[Token], ctx: LexContext) -> bool {
    let Some(last) = tokens.last() else { return false };
    if !last.kind.is_unterminated() {
        return false;
    }
    let admitted = matches!(
        (last.kind, ctx.app_quote()),
        (Kind::AttrValueTail { closed: false }, _)
            | (Kind::AttrValueDq { closed: false }, Some(b'"'))
            | (Kind::AttrValueSq { closed: false }, Some(b'\''))
    );
    !admitted
}

/// Concatenate the tokens' text (the inverse of [`lex`]).
pub fn render(tokens: &[Token]) -> String {
    tokens.iter().map(|t| t.text.as_str()).collect()
}

// ── scanning primitives ─────────────────────────────────────────────────────────

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')
}

/// ASCII alpha starts a tag name (HTML5 data state: `<` + alpha → tag open).
fn starts_tag_name(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

/// Tag / attribute name end: whitespace, `/`, `>` (and `=` for attribute names, handled
/// by the caller).
fn name_end(c: u8) -> bool {
    is_space(c) || c == b'/' || c == b'>'
}

// ── the lexer ────────────────────────────────────────────────────────────────────

/// Lex `src` starting in `ctx`. Total and lossless (see the module docs).
pub fn lex(src: &str, ctx: LexContext) -> Vec<Token> {
    if ctx == LexContext::Unknown {
        return lex_auto(src).1;
    }
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;

    // An attribute context leads with the tail of the application's value, then we are
    // inside the tag's attribute list.
    let in_tag_after_tail = match ctx {
        LexContext::AttrDq | LexContext::AttrSq => {
            let q = ctx.app_quote().unwrap();
            let (end, closed) = scan_to_byte(b, 0, q, /* include */ true);
            out.push(Token::new(Kind::AttrValueTail { closed }, &src[..end]));
            i = end;
            true
        }
        LexContext::AttrUnq => {
            // The application wrote `attr=` and the payload comes next: the tokenizer is in
            // the BEFORE-attribute-value state, which skips ASCII whitespace and, on a quote,
            // starts a QUOTED value (HTML5 §13.2.5.36). So leading whitespace belongs to the
            // tail (it cannot break out), and a leading quote makes the tail run to the
            // matching quote. Otherwise the unquoted value runs to whitespace or `>`.
            let start = b.iter().position(|&c| !is_space(c)).unwrap_or(b.len());
            let (end, closed) = match b.get(start) {
                Some(&q @ (b'"' | b'\'')) => scan_to_byte(b, start + 1, q, true),
                Some(_) => {
                    let end = scan_unquoted_value(b, start);
                    (end, end < b.len())
                }
                None => (b.len(), false),
            };
            out.push(Token::new(Kind::AttrValueTail { closed }, &src[..end]));
            i = end;
            true
        }
        // Body and URL start in the data state.
        LexContext::HtmlBody | LexContext::Url => false,
        LexContext::Unknown => unreachable!("handled above"),
    };

    if in_tag_after_tail {
        i = lex_in_tag(src, b, i, &mut out);
    }
    lex_data(src, b, i, &mut out);
    out
}

/// Lex from `i` in the DATA state (text, tags, comments, entities) to the end.
fn lex_data(src: &str, b: &[u8], mut i: usize, out: &mut Vec<Token>) {
    let mut text_start = i;
    let flush_text = |out: &mut Vec<Token>, from: usize, to: usize| {
        if to > from {
            out.push(Token::new(Kind::Text, &src[from..to]));
        }
    };
    while i < b.len() {
        match b[i] {
            b'<' if i + 1 < b.len() && starts_tag_name(b[i + 1]) => {
                flush_text(out, text_start, i);
                i = lex_start_tag(src, b, i, out);
                text_start = i;
            }
            b'<' if src[i..].starts_with("<!--") => {
                flush_text(out, text_start, i);
                let (end, closed) = match src[i + 4..].find("-->") {
                    Some(rel) => (i + 4 + rel + 3, true),
                    None => (b.len(), false),
                };
                out.push(Token::new(Kind::Comment { closed }, &src[i..end]));
                i = end;
                text_start = i;
            }
            b'<' if i + 1 < b.len() && b[i + 1] == b'/' && b.get(i + 2).is_some_and(|&c| starts_tag_name(c)) => {
                flush_text(out, text_start, i);
                let (end, _) = scan_to_byte(b, i + 2, b'>', true);
                out.push(Token::new(Kind::TagClose, &src[i..end]));
                i = end;
                text_start = i;
            }
            b'&' => {
                if let Some(end) = scan_entity(b, i) {
                    flush_text(out, text_start, i);
                    out.push(Token::new(Kind::Entity, &src[i..end]));
                    i = end;
                    text_start = i;
                } else {
                    i += 1;
                }
            }
            _ => {
                let ch = src[i..].chars().next().expect("char boundary");
                i += ch.len_utf8();
            }
        }
    }
    flush_text(out, text_start, b.len());
}

/// Lex a start tag beginning at `i` (`b[i] == '<'`, `b[i+1]` alpha). Emits the `<name`
/// token and its attribute list, and the raw script text when it is a `<script>`.
/// Returns the index just past the tag (and its script content, if any).
fn lex_start_tag(src: &str, b: &[u8], i: usize, out: &mut Vec<Token>) -> usize {
    // `<name`
    let mut j = i + 1;
    while j < b.len() && !name_end(b[j]) {
        j += 1;
    }
    let name = src[i + 1..j].to_ascii_lowercase();
    out.push(Token::new(Kind::TagOpen, &src[i..j]));
    let after = lex_in_tag(src, b, j, out);
    // Script raw-text state: content up to `</script`.
    if name == "script" {
        let rel = ci_find(&src[after..], "</script");
        let end = rel.map_or(b.len(), |r| after + r);
        if end > after {
            out.push(Token::new(Kind::ScriptText, &src[after..end]));
        }
        return lex_data_tagclose(src, b, end, out);
    }
    after
}

/// After script text, consume the `</script …>` close tag if present (data state
/// otherwise handles the rest). Returns the index past the close tag.
fn lex_data_tagclose(src: &str, b: &[u8], i: usize, out: &mut Vec<Token>) -> usize {
    if i < b.len() && b[i] == b'<' && b.get(i + 1) == Some(&b'/') {
        let (end, _) = scan_to_byte(b, i + 2, b'>', true);
        out.push(Token::new(Kind::TagClose, &src[i..end]));
        end
    } else {
        i
    }
}

/// Lex the attribute list from `i` (just after a tag name, or after breaking out of the
/// application's value). Stops after the tag's `>` (consumed as [`Kind::TagEnd`]) or at
/// end of input. Returns the index to continue the data state from.
fn lex_in_tag(src: &str, b: &[u8], mut i: usize, out: &mut Vec<Token>) -> usize {
    while i < b.len() {
        match b[i] {
            c if is_space(c) => {
                let start = i;
                while i < b.len() && is_space(b[i]) {
                    i += 1;
                }
                out.push(Token::new(Kind::TagWhitespace, &src[start..i]));
            }
            b'/' => {
                out.push(Token::new(Kind::Slash, "/"));
                i += 1;
            }
            b'>' => {
                out.push(Token::new(Kind::TagEnd, ">"));
                return i + 1;
            }
            b'=' => {
                // An `=` with no attribute name before it (HTML5 keeps it as part of a
                // name in some states; we surface it so a value can still follow).
                out.push(Token::new(Kind::Eq, "="));
                i += 1;
                i = lex_attr_value(src, b, i, out);
            }
            _ => {
                // Attribute name, then optional `=` value.
                let start = i;
                while i < b.len() && !name_end(b[i]) && b[i] != b'=' {
                    i += 1;
                }
                out.push(Token::new(Kind::AttrName, &src[start..i]));
                if i < b.len() && b[i] == b'=' {
                    out.push(Token::new(Kind::Eq, "="));
                    i += 1;
                    i = lex_attr_value(src, b, i, out);
                }
            }
        }
    }
    i
}

/// Lex an attribute value at `i` (right after an `=`), consuming leading whitespace as a
/// separate token first (HTML5 before-attribute-value state). Returns the index after.
fn lex_attr_value(src: &str, b: &[u8], mut i: usize, out: &mut Vec<Token>) -> usize {
    while i < b.len() && is_space(b[i]) {
        let start = i;
        while i < b.len() && is_space(b[i]) {
            i += 1;
        }
        out.push(Token::new(Kind::TagWhitespace, &src[start..i]));
    }
    if i >= b.len() {
        return i;
    }
    match b[i] {
        b'"' => {
            let (end, closed) = scan_to_byte(b, i + 1, b'"', true);
            out.push(Token::new(Kind::AttrValueDq { closed }, &src[i..end]));
            end
        }
        b'\'' => {
            let (end, closed) = scan_to_byte(b, i + 1, b'\'', true);
            out.push(Token::new(Kind::AttrValueSq { closed }, &src[i..end]));
            end
        }
        b'>' => i, // empty value before `>`; the caller's loop emits the TagEnd
        _ => {
            let end = scan_unquoted_value(b, i);
            out.push(Token::new(Kind::AttrValueUnq, &src[i..end]));
            end
        }
    }
}

/// Scan from `start` to the first `q`; `include` keeps `q` in the span. Returns
/// `(end, closed)`; `closed = false` (and `end = len`) when `q` never occurs.
fn scan_to_byte(b: &[u8], start: usize, q: u8, include: bool) -> (usize, bool) {
    match b[start..].iter().position(|&c| c == q) {
        Some(rel) => {
            let at = start + rel;
            (if include { at + 1 } else { at }, true)
        }
        None => (b.len(), false),
    }
}

/// Unquoted attribute value: runs to ASCII whitespace or `>` (HTML5 unquoted-value
/// state); `/` is part of it. Returns the end index.
fn scan_unquoted_value(b: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < b.len() && !is_space(b[i]) && b[i] != b'>' {
        i += 1;
    }
    i
}

/// An HTML character reference starting at `b[i] == '&'`: `&name;`, `&#NN;`, `&#xHH;`.
/// Returns the index past the `;` (entities here always end in `;`, the strict form the
/// normalizer decodes), or `None` when it is a bare `&`.
fn scan_entity(b: &[u8], i: usize) -> Option<usize> {
    debug_assert_eq!(b[i], b'&');
    let semi = b[i + 1..].iter().take(32).position(|&c| c == b';')? + i + 1;
    let body = &b[i + 1..semi];
    if body.is_empty() {
        return None;
    }
    let ok = if body[0] == b'#' {
        match body.get(1) {
            Some(&(b'x' | b'X')) => body.len() > 2 && body[2..].iter().all(u8::is_ascii_hexdigit),
            _ => body.len() > 1 && body[1..].iter().all(u8::is_ascii_digit),
        }
    } else {
        body.iter().all(u8::is_ascii_alphanumeric)
    };
    ok.then_some(semi + 1)
}

/// Case-insensitive `find` for an ASCII needle.
fn ci_find(haystack: &str, needle: &str) -> Option<usize> {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() || h.len() < n.len() {
        return (n.is_empty()).then_some(0);
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

// ── unknown context ──────────────────────────────────────────────────────────────

/// Lex a payload whose context is unknown, WITHOUT guessing a quoting state (mirrors
/// [`crate::sql_lex::lex_auto`]). The candidate contexts are [`LexContext::HtmlBody`],
/// [`LexContext::AttrDq`], [`LexContext::AttrSq`], [`LexContext::AttrUnq`] and (PR-6b)
/// [`LexContext::Url`]. Exactly one plausible reading → that context and its tokens;
/// several, or none → [`LexContext::Unknown`] and a consensus stream where every byte
/// opaque in any candidate reading (the plausible ones; all of them when none is) is
/// folded into [`Kind::Ambiguous`]. Never a fallback guess: no plausible reading means
/// `Unknown`, not the "most likely" one. Lossless.
pub fn lex_auto(src: &str) -> (LexContext, Vec<Token>) {
    let contexts =
        [LexContext::HtmlBody, LexContext::AttrDq, LexContext::AttrSq, LexContext::AttrUnq, LexContext::Url];
    let readings: Vec<(LexContext, Vec<Token>)> = contexts.into_iter().map(|ctx| (ctx, lex(src, ctx))).collect();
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

/// Whether `tokens` (the payload lexed in `ctx`) is a grammatically possible XSS
/// injection in that context:
/// - [`LexContext::HtmlBody`]: it opens at least one start tag (inert text is not an
///   injection and must not be mutated);
/// - an attribute context: the payload closes the application's value (a leading
///   [`Kind::AttrValueTail`] `closed: true`), leaves it WITHOUT a tokenizer parse error at
///   that point ([`breakout_parse_error`]), then opens at least one attribute or tag, and
///   nothing is left unterminated (except a final value whose quote matches the
///   application's, which the application closes);
/// - [`LexContext::Url`] (PR-6b): the value is a URL with a script scheme
///   ([`script_scheme`]: `javascript:`, `vbscript:`, `data:`), read with the HTML and URL
///   parsing rules the browser applies to an attribute value, and nothing is left
///   unterminated. A JavaScript expression that is not a URL (`confirm.call(null,1)`) is
///   not plausible here.
pub fn plausible(tokens: &[Token], ctx: LexContext) -> bool {
    match ctx {
        LexContext::HtmlBody => {
            tokens.iter().any(|t| t.kind == Kind::TagOpen)
                && !tokens.iter().any(|t| t.kind.is_unterminated())
        }
        LexContext::AttrDq | LexContext::AttrSq | LexContext::AttrUnq => {
            let first_closed = matches!(
                tokens.first().map(|t| t.kind),
                Some(Kind::AttrValueTail { closed: true })
            );
            if !first_closed || breakout_parse_error(tokens, ctx).is_some() {
                return false;
            }
            // Something after the tail that is an attribute name or a new tag.
            let injects = tokens
                .iter()
                .skip(1)
                .any(|t| matches!(t.kind, Kind::AttrName | Kind::TagOpen | Kind::TagEnd));
            if !injects {
                return false;
            }
            // Nothing left unterminated except a final value with the app's own quote.
            let app_quote = ctx.app_quote();
            let last = tokens.iter().rposition(|t| t.kind != Kind::TagWhitespace);
            for (k, t) in tokens.iter().enumerate() {
                if t.kind.is_unterminated() {
                    let final_matching = Some(k) == last
                        && match (t.kind, app_quote) {
                            (Kind::AttrValueDq { .. }, Some(b'"')) => t.text.starts_with('"'),
                            (Kind::AttrValueSq { .. }, Some(b'\'')) => t.text.starts_with('\''),
                            _ => false,
                        };
                    if !final_matching {
                        return false;
                    }
                }
            }
            true
        }
        LexContext::Url => {
            script_scheme(&render(tokens)).is_some() && !tokens.iter().any(|t| t.kind.is_unterminated())
        }
        LexContext::Unknown => false,
    }
}

/// The HTML5 tokenizer parse error (by its spec name) the payload triggers at the point
/// where it leaves the application's attribute value, if any; `None` when it leaves it
/// cleanly. A reading that needs the tokenizer's ERROR RECOVERY to get out of the
/// application's value is not a grammatical injection in that context ([`plausible`]).
/// It is the rule PR-6a applied to a `<` in an unquoted value, extended to every error
/// the tokenizer defines at that transition (WHATWG HTML §13.2.5, tokenization):
///
/// - a QUOTED value (`attr-dq`, `attr-sq`, or `attr-unq` whose payload starts with a
///   quote): after the closing quote (the "after attribute value (quoted)" state) only
///   ASCII whitespace, `/` or `>` may follow — anything else is
///   `missing-whitespace-between-attributes`; a `/` not followed by `>` is
///   `unexpected-solidus-in-tag`;
/// - an UNQUOTED value (`attr-unq`): a quote, `<`, `=` or a backtick inside it is
///   `unexpected-character-in-unquoted-attribute-value`; an empty value right before `>`
///   is `missing-attribute-value`;
/// - the FIRST attribute the payload injects: a name holding a quote or `<` is
///   `unexpected-character-in-attribute-name`, a name starting with `=` is
///   `unexpected-equals-sign-before-attribute-name`.
///
/// Errors further into the payload's own markup are not considered: they do not decide
/// WHERE the payload sits, only how well-formed its own attributes are.
pub fn breakout_parse_error(tokens: &[Token], ctx: LexContext) -> Option<&'static str> {
    let tail = tokens.first()?;
    if tail.kind != (Kind::AttrValueTail { closed: true }) {
        return None;
    }
    let value = tail.text.trim_start_matches(|c: char| c.is_ascii() && is_space(c as u8));
    let quoted = match ctx {
        LexContext::AttrDq | LexContext::AttrSq => true,
        LexContext::AttrUnq => value.starts_with(['"', '\'']),
        _ => return None,
    };
    let rest = &tokens[1..];
    if quoted {
        match rest.first().map(|t| t.kind) {
            None | Some(Kind::TagWhitespace) | Some(Kind::TagEnd) => {}
            Some(Kind::Slash) => {
                if rest.get(1).map(|t| t.kind) != Some(Kind::TagEnd) {
                    return Some("unexpected-solidus-in-tag");
                }
            }
            Some(_) => return Some("missing-whitespace-between-attributes"),
        }
    } else {
        if value.contains(['"', '\'', '<', '=', '`']) {
            return Some("unexpected-character-in-unquoted-attribute-value");
        }
        if value.is_empty() && rest.first().map(|t| t.kind) == Some(Kind::TagEnd) {
            return Some("missing-attribute-value");
        }
    }
    // The first token of the injected attribute list that is not whitespace / a slash.
    match rest.iter().find(|t| !matches!(t.kind, Kind::TagWhitespace | Kind::Slash)) {
        Some(t) if t.kind == Kind::Eq => Some("unexpected-equals-sign-before-attribute-name"),
        Some(t) if t.kind == Kind::AttrName && t.text.contains(['"', '\'', '<']) => {
            Some("unexpected-character-in-attribute-name")
        }
        _ => None,
    }
}

/// The script scheme a URL value starts with (`"javascript"`, `"vbscript"`, `"data"`),
/// read the way the browser reads a URL attribute value: character references are decoded
/// first (the HTML tokenizer does it inside attribute values; here the normalizer's own
/// decoder, `waf_normalizer::url::html_entity_decode_evasion`, which leaves the five
/// structural characters alone — none can appear in a scheme), then the WHATWG URL parser
/// strips leading C0 controls and spaces and removes every ASCII tab or newline, and the
/// scheme is `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` up to the first `:`, compared
/// case-insensitively. `None` for anything else (a relative URL, an `http:` URL, a bare
/// JavaScript expression).
pub fn script_scheme(value: &str) -> Option<&'static str> {
    let decoded = waf_normalizer::url::html_entity_decode_evasion(value).unwrap_or_else(|| value.to_string());
    let cleaned: String = decoded
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let (scheme, _) = cleaned.split_once(':')?;
    let mut chars = scheme.chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !valid {
        return None;
    }
    match scheme.to_ascii_lowercase().as_str() {
        "javascript" => Some("javascript"),
        "vbscript" => Some("vbscript"),
        "data" => Some("data"),
        _ => None,
    }
}

/// Fold every byte opaque in at least one candidate reading into [`Kind::Ambiguous`]
/// tokens; keep the first reading's tokens that are non-opaque in all of them. Lossless.
/// (Byte-for-byte the same shape as [`crate::sql_lex`]'s `consensus`.)
fn consensus(src: &str, readings: &[&Vec<Token>]) -> Vec<Token> {
    let mut maybe_opaque = vec![false; src.len()];
    for reading in readings {
        let mut at = 0;
        for t in reading.iter() {
            if t.kind.is_opaque() {
                maybe_opaque[at..at + t.text.len()].fill(true);
            }
            at += t.text.len();
        }
    }
    let mut out: Vec<Token> = Vec::new();
    let mut at = 0;
    for t in readings[0].iter() {
        let len = t.text.len();
        if maybe_opaque[at..at + len].contains(&true) {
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

// ── JS / URL value view (X2, X5) ─────────────────────────────────────────────────

/// A coarse JavaScript / URL token, enough for the mutators to find reliable boundaries
/// inside a handler value or a `javascript:` URL body. NOT a JS parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsKind {
    /// An identifier / keyword (`alert`, `location`, `name`, `top`).
    Ident,
    /// A number.
    Number,
    /// A `'…'` / `"…"` string (quotes included); `closed` is false at end of input.
    Str,
    /// A `` `…` `` template literal (backticks included).
    Template,
    /// `(` `)` `[` `]` `{` `}` `.` `,` `;` `=` `:` `+` … one punctuation char.
    Punct,
    /// A run of whitespace.
    Space,
    /// Any other byte.
    Other,
}

/// One JS/URL token: kind and exact text (contiguous slice; the view round-trips).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsToken {
    pub kind: JsKind,
    pub text: String,
}

/// Tokenize the JavaScript-ish content of a value (a handler body, or the part of a
/// `javascript:` URL after the scheme). Lossless. Strings and template literals are
/// atomic so a mutator never splits them.
pub fn js_view(src: &str) -> Vec<JsToken> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let (kind, end) = if c.is_ascii_whitespace() {
            let mut j = i;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            (JsKind::Space, j)
        } else if c == b'\'' || c == b'"' {
            let (end, _) = js_scan_string(b, i + 1, c);
            (JsKind::Str, end)
        } else if c == b'`' {
            let (end, _) = js_scan_string(b, i + 1, b'`');
            (JsKind::Template, end)
        } else if c.is_ascii_digit() {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'.') {
                j += 1;
            }
            (JsKind::Number, j)
        } else if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'$') {
                j += 1;
            }
            (JsKind::Ident, j)
        } else if c.is_ascii_punctuation() {
            (JsKind::Punct, i + 1)
        } else {
            let ch = src[i..].chars().next().expect("char boundary");
            (JsKind::Other, i + ch.len_utf8())
        };
        out.push(JsToken { kind, text: src[i..end].to_string() });
        i = end;
    }
    out
}

/// Scan a JS string / template body (escapes with `\`) to the matching quote `q`.
fn js_scan_string(b: &[u8], start: usize, q: u8) -> (usize, bool) {
    let mut i = start;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            c if c == q => return (i + 1, true),
            _ => i += 1,
        }
    }
    (b.len(), false)
}

/// The byte offset of the end of a leading `javascript:` scheme in `value`, reading it the
/// way the browser URL parser does: ASCII whitespace and C0 controls inside the scheme are
/// ignored, leading C0/space are stripped. `None` when `value` does not start (after that
/// stripping) with the `javascript` scheme followed by `:`. The offset points just past
/// the `:`.
pub fn javascript_scheme_end(value: &str) -> Option<usize> {
    let b = value.as_bytes();
    let mut i = 0;
    while i < b.len() && (b[i] <= b' ') {
        i += 1;
    }
    for expected in b"javascript" {
        // Skip TAB/LF/CR between scheme letters (browser URL parsing).
        while i < b.len() && matches!(b[i], b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i >= b.len() || !b[i].eq_ignore_ascii_case(expected) {
            return None;
        }
        i += 1;
    }
    while i < b.len() && matches!(b[i], b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    (i < b.len() && b[i] == b':').then_some(i + 1)
}
