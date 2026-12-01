// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The minimal HTML lexer: byte-for-byte round-trip in every context, the HTML5
//! tokenizer edge cases the mutators rely on, the conservative unknown-context resolution,
//! and the JS/URL value view.

use waf_adversarial::html_lex::{
    javascript_scheme_end, js_view, lex, lex_auto, render, JsKind, Kind, LexContext,
};
use LexContext::{AttrDq, AttrSq, AttrUnq, HtmlBody, Url};

fn kinds(s: &str, ctx: LexContext) -> Vec<Kind> {
    lex(s, ctx).iter().map(|t| t.kind).collect()
}

#[test]
fn round_trips_in_every_context() {
    let samples = [
        "<img src=x onerror=alert(1)>",
        "<svg/onload=print()><!-- c --> text &amp; more",
        "<script>var x = `a`; location=name</script>",
        "<a href=\"javascript:alert(1)\" title='x'>link</a>",
        "\" onfocus=print() autofocus x=",
        "plain text, no markup at all",
        "<x a=\"unclosed quote > still value",
        "<div class=a/b=c>",
        "javascript:alert`1`",
        "&lt;not a tag&gt; &#99; &bad",
    ];
    for s in samples {
        for ctx in [HtmlBody, AttrDq, AttrSq, AttrUnq, Url] {
            assert_eq!(render(&lex(s, ctx)), s, "lossy ({ctx}) on {s:?}");
        }
        assert_eq!(render(&lex_auto(s).1), s, "lossy (auto) on {s:?}");
    }
}

#[test]
fn tag_and_attribute_tokenization() {
    // Tag open, attributes (quoted, unquoted), tag end.
    assert_eq!(
        kinds("<img src=x onerror=\"y\">", HtmlBody),
        [
            Kind::TagOpen,
            Kind::TagWhitespace,
            Kind::AttrName,
            Kind::Eq,
            Kind::AttrValueUnq,
            Kind::TagWhitespace,
            Kind::AttrName,
            Kind::Eq,
            Kind::AttrValueDq { closed: true },
            Kind::TagEnd,
        ]
    );
    // `/` between attributes is its own token, not part of a value (X4).
    assert_eq!(kinds("<svg/onload=x>", HtmlBody), [Kind::TagOpen, Kind::Slash, Kind::AttrName, Kind::Eq, Kind::AttrValueUnq, Kind::TagEnd]);
    // A form feed ends an unquoted value and separates attributes (X4).
    let t = lex("<img src=x\x0conerror=y>", HtmlBody);
    assert!(t.iter().any(|t| t.kind == Kind::AttrName && t.text == "onerror"), "{t:?}");
}

#[test]
fn unclosed_quote_is_marked_open() {
    let t = lex("<a title=\"never closed", HtmlBody);
    assert!(t.iter().any(|t| t.kind == Kind::AttrValueDq { closed: false }));
    assert!(t.iter().any(|t| t.kind.is_unterminated()));
}

#[test]
fn comment_entity_and_script_text_are_opaque() {
    let t = lex("<!-- <img onerror=x> -->", HtmlBody);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].kind, Kind::Comment { closed: true });
    assert!(t[0].kind.is_opaque());

    let t = lex("<script>a<b onerror=c</script>", HtmlBody);
    // `<b onerror=c` is inside script raw text, never read as a tag.
    assert!(t.iter().any(|t| t.kind == Kind::ScriptText && t.text.contains("onerror")));
    assert!(t.iter().any(|t| t.kind == Kind::TagClose));

    let t = lex("x &amp; &#99; &bad y", HtmlBody);
    assert_eq!(t.iter().filter(|t| t.kind == Kind::Entity).count(), 2, "{t:?}");
}

#[test]
fn attribute_contexts_lead_with_the_value_tail() {
    assert_eq!(lex("x\" onfocus=y", AttrDq)[0].kind, Kind::AttrValueTail { closed: true });
    assert_eq!(lex("x' onfocus=y", AttrSq)[0].kind, Kind::AttrValueTail { closed: true });
    assert_eq!(lex("x onfocus=y", AttrUnq)[0].kind, Kind::AttrValueTail { closed: true });
    // A value that never closes stays an open tail.
    assert_eq!(lex("never closes", AttrDq)[0].kind, Kind::AttrValueTail { closed: false });
}

#[test]
fn unknown_context_resolves_or_stays_ambiguous() {
    // A full tag resolves uniquely to html-body.
    assert_eq!(lex_auto("<img src=x onerror=alert(1)>").0, HtmlBody);
    // A value with no tag and no quote breakout is not a plausible injection → Unknown,
    // and every region that could be an attribute value stays opaque.
    let (ctx, toks) = lex_auto("document.cookie");
    assert_eq!(ctx, LexContext::Unknown);
    assert!(toks.iter().all(|t| t.kind == Kind::Ambiguous || !t.kind.is_opaque()));
}

#[test]
fn js_view_keeps_strings_and_templates_atomic() {
    let v = js_view("alert('a,b');x=`t,emplate`");
    assert!(v.iter().any(|t| t.kind == JsKind::Str && t.text == "'a,b'"));
    assert!(v.iter().any(|t| t.kind == JsKind::Template && t.text == "`t,emplate`"));
    assert_eq!(v.iter().map(|t| t.text.as_str()).collect::<String>(), "alert('a,b');x=`t,emplate`");
}

#[test]
fn javascript_scheme_end_reads_like_the_browser() {
    assert_eq!(javascript_scheme_end("javascript:alert(1)"), Some(11));
    assert_eq!(javascript_scheme_end("  javascript:x"), Some(13));
    // TAB/CR/LF inside the scheme are ignored by the URL parser.
    assert_eq!(javascript_scheme_end("java\tscript:x").map(|_| true), Some(true));
    assert_eq!(javascript_scheme_end("notascheme:x"), None);
    assert_eq!(javascript_scheme_end("vbscript:x"), None);
}
