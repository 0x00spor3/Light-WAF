// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The normalized token SKELETON of a payload (plan §2.8): the minimized payload passed
//! through the SQL lexer ([`crate::sql_lex`]) and reduced to token classes, so that two
//! bypasses that differ only in literals, identifiers, keyword case or the random
//! choices of the search get the SAME skeleton, while a change of technique (a line
//! comment instead of a block comment, a tautology operator, a set operator) changes it.
//! The fingerprint of a finding ([`crate::finding::fingerprint`]) hashes it.
//!
//! Token classes (space-joined):
//! - keywords of [`crate::sql_lex::KEYWORDS`]: kept, lower-cased (`union`, `select`, `or`,
//!   `between`, …): a keyword added to the lexer changes skeletons;
//! - identifiers: `I`, except the attack-relevant names of [`SENSITIVE_NAMES`] (time,
//!   error and file functions, metadata), kept lower-cased; a quoted identifier is `I`;
//! - literals: `N` (number, any base), `S` (string, closed or open); the application's
//!   string end in a string context (`admin'`, `'`) is `S_END`;
//! - parentheses: `LPAREN` / `RPAREN` (two classes, not one `PAREN`, so `(1)<(2)` and
//!   `)1(<)2(` do not collide); `,` and `;` as themselves; operators verbatim (`=`, `<`,
//!   `||`, `<=>`, …); any other character `OTHER`; an ambiguous region of an unknown
//!   context `AMB`;
//! - separators: `CMT_LINE` (`#…` / `--…`, with the newline that ends it), `CMT_BLOCK`
//!   (`/* … */`), `CMT_VERSIONED` (MySQL `/*! … */`, which carries code), and `WS` for
//!   whitespace OTHER than plain ASCII spaces (tab, newline, CR, VT, NBSP, … — itself an
//!   evasion technique). A run of plain spaces is the default token separator and leaves
//!   no class, as in the plan's example (`1 UNION#x\nSELECT 1,2` →
//!   `N union CMT_LINE select N , N`). Consecutive identical separator classes collapse
//!   to one (`/**/ /**/` → `CMT_BLOCK`).
//!
//! - a keyword right after a number, with no separator: `GLUE` between them (`1union
//!   select` → `N GLUE union select`). A keyword glued to a numeric literal is a technique of
//!   its own (S11, PostgreSQL ≤ 14; M2 family 8), which a rule fix for the spaced form did
//!   not close.
//!
//! Limits (documented, part of [`SKELETON_VERSION`]): other adjacency is not recorded, so
//! `OR(1)` and `OR (1)` share a skeleton (a rule fix for one closes the other).
//!
//! **Any change to the lexer or to these rules must increment [`SKELETON_VERSION`]**: the
//! PR-5b baseline records the version it was built with.

use crate::sql_lex::{lex, Kind, LexContext, Token};

/// Version of the skeleton rules AND of the lexer they read. Increment on any change.
///
/// - 1: PR-5a.
/// - 2: the lexer reads `--` + ANY character as a line comment (FIX-5 D-4; before, only
///   `--` + whitespace / control / end), and a line comment token includes the `\n` that
///   ends it, so whitespace AFTER that newline (`#x\n\tSELECT`) is now its own `WS`.
/// - 3: the lexer reads `1.` as one number (before: `1` then the operator `.`), and a number
///   immediately followed by a keyword gets a `GLUE` class between them (S11, FIX-8 §3).
pub const SKELETON_VERSION: u32 = 3;

/// Identifiers kept by name (lower case): functions and objects whose presence IS the
/// technique (time-based, error-based, file access, metadata, string building).
pub const SENSITIVE_NAMES: &[&str] = &[
    "sleep", "benchmark", "pg_sleep", "delay", "extractvalue", "updatexml", "load_file", "outfile",
    "dumpfile", "xp_cmdshell", "information_schema", "@@version", "version", "database", "user",
    "current_user", "concat", "concat_ws", "group_concat", "char", "chr", "ascii", "substring", "substr",
    "mid", "if", "json_extract", "json_depth", "exp",
];

/// The skeleton of `payload` read in `ctx` (the context of the subject it came from;
/// [`LexContext::Unknown`] goes through the lexer's conservative consensus).
pub fn skeleton(payload: &str, ctx: LexContext) -> String {
    skeleton_of(&lex(payload, ctx))
}

/// The skeleton of an already-lexed token stream.
pub fn skeleton_of(tokens: &[Token]) -> String {
    let mut out: Vec<String> = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if t.kind == Kind::Keyword && i > 0 && tokens[i - 1].kind == Kind::Number {
            out.push("GLUE".to_string());
        }
        let class = match t.kind {
            Kind::Whitespace => {
                // Plain spaces are the default separator. (The newline that ends a line
                // comment is part of the comment token itself.)
                if t.text.bytes().all(|b| b == b' ') {
                    continue;
                }
                "WS".to_string()
            }
            Kind::LineComment => "CMT_LINE".to_string(),
            Kind::BlockComment { .. } if t.text.starts_with("/*!") => "CMT_VERSIONED".to_string(),
            Kind::BlockComment { .. } => "CMT_BLOCK".to_string(),
            Kind::Keyword => t.text.to_ascii_lowercase(),
            Kind::Ident => {
                let lower = t.text.to_ascii_lowercase();
                if SENSITIVE_NAMES.contains(&lower.as_str()) {
                    lower
                } else {
                    "I".to_string()
                }
            }
            Kind::QuotedIdent { .. } => "I".to_string(),
            Kind::Number => "N".to_string(),
            Kind::Str { .. } => "S".to_string(),
            Kind::StrTail { .. } => "S_END".to_string(),
            Kind::LParen => "LPAREN".to_string(),
            Kind::RParen => "RPAREN".to_string(),
            Kind::Comma => ",".to_string(),
            Kind::Semicolon => ";".to_string(),
            Kind::Operator => t.text.to_ascii_lowercase(),
            Kind::Other => "OTHER".to_string(),
            Kind::Ambiguous => "AMB".to_string(),
        };
        let separator = t.kind.is_separator();
        if separator && out.last() == Some(&class) {
            continue;
        }
        out.push(class);
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_example() {
        assert_eq!(skeleton("1 UNION#x\nSELECT 1,2", LexContext::Code), "N union CMT_LINE select N , N");
    }

    #[test]
    fn a_glued_keyword_is_its_own_class() {
        assert_eq!(skeleton("1union select 1,2", LexContext::Code), "N GLUE union select N , N");
        assert_eq!(skeleton("1 union select 1,2", LexContext::Code), "N union select N , N");
        assert_eq!(skeleton("1.5OR 1=1", LexContext::Code), "N GLUE or N = N");
        assert_eq!(skeleton("1abc", LexContext::Code), "N I", "a glued identifier is not a keyword");
    }
}
