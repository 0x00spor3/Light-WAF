// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Word boundaries next to non-ASCII characters (FIX-NONASCII, ARCHITECTURE §7).
//!
//! Datapath rules write `(?-u:\b)`, because a Unicode `\b` makes the lazy DFA give up on
//! non-ASCII text (`dfa_cache_budget.rs`). Where the ASCII form would change a match, a rule
//! writes the boundary as a class instead:
//!
//! - **E**, the Unicode word boundary as a class at the edge of the pattern: `(?:^|\W)` before
//!   the keyword, `(?:$|\W)` after it. It consumes one character, so it is the same boundary
//!   only for set membership, which is all the datapath uses. The first test pins that E gives
//!   the same answer as `\b` on every neighbour character.
//! - **C**, `ssrf-private-ip`'s end of the last octet, `(?:$|[^a-z_\d])`.
//!
//! The rule-level traps live here, not in the corpus, when the corpus cannot hold them: the
//! corpus runs at PL3, where `hdr-crlf-control-char` / `hdr-crlf-in-body` flag ANY CR/LF, so
//! a `mail-command-injection` trap (a line that starts with Spanish `Quité`) is never clean.

use regex::Regex;
use waf_detection::{mail, rce, sqli, ssrf, Rule};

fn pattern(table: &[Rule], id: &str) -> &'static str {
    table.iter().find(|r| r.id == id).unwrap_or_else(|| panic!("rule {id} not found")).pattern
}

const E_START: &str = r"(?:^|\W)";
const E_END: &str = r"(?:$|\W)";

/// The E rules: (rule id, pattern, the E class it uses).
fn e_rules() -> [(&'static str, &'static str, &'static str); 4] {
    [
        ("rce-chained-command", pattern(rce::RCE_RULES, "rce-chained-command"), E_END),
        ("sqli-stacked-query", pattern(sqli::SQLI_RULES, "sqli-stacked-query"), E_END),
        ("mail-command-injection", pattern(mail::MAIL_RULES, "mail-command-injection"), E_END),
        ("sqli-time-based", pattern(sqli::SQLI_RULES, "sqli-time-based"), E_START),
    ]
}

/// The same rule with the E class put back as a Unicode `\b` (the form before FIX-NONASCII),
/// and with it as an ASCII `(?-u:\b)` (the form E avoids).
fn variants(p: &str, class: &str) -> (Regex, Regex, Regex) {
    assert_eq!(p.matches(class).count(), 1, "the E class appears once in {p}");
    let rx = |s: String| Regex::new(&s).expect("pattern compiles");
    (rx(p.to_string()), rx(p.replace(class, r"\b")), rx(p.replace(class, r"(?-u:\b)")))
}

/// Characters next to the keyword: the edges, ASCII word and non-word characters, Latin and
/// CJK letters, a combining mark, ZWJ, a non-ASCII digit, `ſ`, and the non-ASCII non-word
/// characters (U+FFFD, NBSP, U+3000, a curly quote).
const NEIGHBOURS: &[&str] = &[
    "", " ", "a", "Z", "1", "_", "(", ";", "é", "ü", "東", "の", "\u{0301}", "\u{200D}", "\u{0661}", "\u{017F}",
    "\u{FFFD}", "\u{00A0}", "\u{3000}", "\u{201C}",
];

#[test]
fn exact_boundary_classes_give_the_unicode_boundary_answer() {
    let mut differ = Vec::new();
    for (id, p, class) in e_rules() {
        let (e, unicode, _) = variants(p, class);
        // Inputs: the rule's keywords between two neighbours, in the rule's own context.
        let words: &[&str] = match id {
            "rce-chained-command" => &["a; cat", "a;id", "a & ls", "a| ping", "a; whoami"],
            "sqli-stacked-query" => &["1; insert", "1;call", "1; select", "1; exec"],
            "mail-command-injection" => &["x\nQUIT", "x\nV1 STARTTLS", "x\r\nhelo", "x\nMAIL FROM"],
            "sqli-time-based" => &["sleep(5)", "benchmark(1,x)", "\u{017F}leep(5)", "waitfor delay ('0')"],
            _ => unreachable!(),
        };
        for word in words {
            for before in NEIGHBOURS {
                for after in NEIGHBOURS {
                    let hay = format!("{before}{word}{after}");
                    if e.is_match(&hay) != unicode.is_match(&hay) {
                        differ.push(format!("{id}: {:?} E={} \\b={}", hay, e.is_match(&hay), unicode.is_match(&hay)));
                    }
                }
            }
        }
    }
    assert!(differ.is_empty(), "an E class differs from the Unicode word boundary:\n{}", differ.join("\n"));
}

/// Legitimate prose an ASCII `(?-u:\b)` would match (it ends the keyword at the accented
/// letter): each E rule must not match it, and the ASCII form must, or the trap tests nothing.
#[test]
fn prose_after_a_keyword_prefix_is_not_a_match() {
    let traps: &[(&str, &str)] = &[
        ("rce-chained-command", "Tome 2; idées reçues sur la cuisine"),
        ("rce-chained-command", "Livres & catégories"),
        ("rce-chained-command", "delfín; pingüino; foca"),
        ("sqli-stacked-query", "Ayer revisé la hoja; inserté los datos en la tabla"),
        ("sqli-stacked-query", "No dije nada; callé y me fui a casa"),
        ("mail-command-injection", "Hola\nQuité el filtro del correo"),
        ("mail-command-injection", "Hola\nYa quité el filtro"),
        ("sqli-time-based", "使用sleep(1)函数"),
    ];
    let mut wrong = Vec::new();
    for (id, text) in traps {
        let (_, p, class) = e_rules().into_iter().find(|(i, _, _)| i == id).expect("E rule");
        let (e, _, ascii) = variants(p, class);
        if e.is_match(text) {
            wrong.push(format!("{id} matches the trap {text:?}"));
        }
        if !ascii.is_match(text) {
            wrong.push(format!("{id}: the ASCII form does not match {text:?}, the trap does not bite"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Kept by E, lost by the ASCII form: `ſleep(` (raw header values get no NFKC copy).
#[test]
fn long_s_sleep_is_kept() {
    let (e, unicode, ascii) = variants(pattern(sqli::SQLI_RULES, "sqli-time-based"), E_START);
    for hay in ["\u{017F}leep(5)", "x \u{017F}leep(5)", "1 and \u{017F}leep(5)"] {
        assert!(e.is_match(hay) && unicode.is_match(hay), "{hay:?} must match");
        assert!(!ascii.is_match(hay), "{hay:?}: the ASCII form matches it too, the case does not bite");
    }
}

/// C: the end of `ssrf-private-ip`'s last octet. A non-ASCII digit still ends it (Unicode `\d`;
/// old JVMs read `١` as `1`), and so do the characters IDNA2003 nameprep deletes (ZWJ, ZWNJ,
/// CGJ, VS16: they were Unicode word characters, so the Unicode `\b` missed them). An ASCII
/// letter, digit or `_` does not end it.
#[test]
fn private_ip_end_class() {
    let re = Regex::new(pattern(ssrf::SSRF_RULES, "ssrf-private-ip")).expect("compiles");
    for hay in [
        "http://10.0.0.1/", "10.0.0.1", "http://10.0.0.\u{0661}/", "10.0.0.\u{0661}", "http://10.0.0.1\u{200D}/",
        "http://10.0.0.1\u{200C}/", "http://10.0.0.1\u{034F}/", "http://10.0.0.1\u{FE0F}/", "http://192.168.1.1:80/",
    ] {
        assert!(re.is_match(hay), "{hay:?} must match ssrf-private-ip");
    }
    for hay in ["10.0.0.1a", "10.0.0.1_", "10.0.0.1234", "v10.0.0.1x"] {
        assert!(!re.is_match(hay), "{hay:?} must not match ssrf-private-ip");
    }
}
