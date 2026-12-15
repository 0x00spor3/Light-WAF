// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! XSS mutators (PR-6a): (a) known outputs, (b) non-target regions untouched, (c) bounded
//! re-application, (d) outputs stay lossless token streams with no new unterminated
//! region; the lexer round-trip, the unknown-context opacity guarantee, per-family
//! coverage, the neutralized-X6 non-regression on the real WAF, and the bridge to the
//! ablated fixtures (PR-0 bypasses reproduced: X1 → A4, X2 → A3, X5 → the entity channel).

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use ablated_rules::*;
use waf_adversarial::ablated::{xss_rules, MODULE_XSS};
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::html_lex::{ends_open, lex, render, LexContext};
use waf_adversarial::mutator::{
    mutate, x1_event_handler, x2_no_paren_call, x3_alt_vector, x4_separator, x5_scheme_obfuscation, x6_midtoken,
    x7_channel, xss_mutators, Html, Interaction, Mutator, Status, Subject,
};
use waf_adversarial::prng::{stream, Xoshiro256StarStar};
use waf_adversarial::{seeds, AblatedOracle, Channel, Decision, Oracle, OutcomeClass, PipelineOracle, Probe};

use LexContext::{HtmlBody, Url};

type HtmlSubject = Subject<Html>;

fn subject(payload: &str, ctx: LexContext) -> HtmlSubject {
    Subject::from_probe(&Probe::new(Channel::query("id"), payload), Some(ctx))
}

/// Payload after applying the `nth` point of `form` (panics if there is none).
fn apply(m: &dyn Mutator<Html>, s: &HtmlSubject, form: &str, nth: usize) -> String {
    let p = m
        .points(s)
        .into_iter()
        .filter(|p| p.form == form)
        .nth(nth)
        .unwrap_or_else(|| panic!("{}: no point #{nth} of form {form} on {:?}", m.id(), s.payload()));
    m.apply(s, &p).payload()
}

fn forms(m: &dyn Mutator<Html>, s: &HtmlSubject) -> Vec<&'static str> {
    m.points(s).iter().map(|p| p.form).collect()
}

// ── (a) known outputs ──────────────────────────────────────────────────────────

#[test]
fn x1_event_handler_known_outputs() {
    let m = x1_event_handler();
    let s = subject("<img src=x onerror=fetch(name)>", HtmlBody);
    assert_eq!(apply(&m, &s, "onpageshow", 0), "<img src=x onpageshow=fetch(name)>");
    assert_eq!(apply(&m, &s, "onfocusin", 0), "<img src=x onfocusin=fetch(name)>");
    assert_eq!(apply(&m, &s, "fill-name", 0), "<img src=x x?y onerror=fetch(name)>");
    // PR-6b tokenizer-divergence forms: a quote kept inside the unquoted value, and a
    // quoted filler that opens and closes (holding `'` and `>`) before the handler.
    assert_eq!(apply(&m, &s, "quote-in-unquoted", 0), "<img src=x\" onerror=fetch(name)>");
    assert_eq!(apply(&m, &s, "quote-reclose", 0), "<img src=x z=\"'>\" onerror=fetch(name)>");
    // Both keep the handler an attribute for the HTML5 tokenizer.
    for form in ["quote-in-unquoted", "quote-reclose"] {
        let out = lex(&apply(&m, &s, form, 0), HtmlBody);
        assert!(out.iter().any(|t| t.text == "onerror"), "{form}: handler no longer an attribute: {out:?}");
    }
    // Offered once: a value already ending with the quote / the filler already there.
    let once = subject("<img src=x\" z=\"'>\" onerror=fetch(name)>", HtmlBody);
    assert!(!forms(&m, &once).contains(&"quote-in-unquoted") && !forms(&m, &once).contains(&"quote-reclose"));
    // No unquoted value right before the handler → no quote-in-unquoted.
    assert!(!forms(&m, &subject("<body onpageshow=print()>", HtmlBody)).contains(&"quote-in-unquoted"));
    // Tag-less attribute breakout: the handler sits after the value tail.
    let b = subject("\" onfocus=print() autofocus x=", LexContext::AttrDq);
    assert_eq!(apply(&m, &b, "onfocusin", 0), "\" onfocusin=print() autofocus x=");
    // A handler already named that way is not offered its own swap.
    assert!(!forms(&m, &subject("<x onpageshow=print()>", HtmlBody)).contains(&"onpageshow"));
}

#[test]
fn x3_alt_vector_known_outputs() {
    let m = x3_alt_vector();
    let s = subject("<body onpageshow=print()>", HtmlBody);
    assert_eq!(apply(&m, &s, "details-ontoggle", 0), "<details open ontoggle=print()>");
    assert_eq!(
        apply(&m, &s, "svg-animate-values", 0),
        "<svg><a><animate attributeName=href values=javascript:print() /><text>x</text></a></svg>"
    );
    assert_eq!(apply(&m, &s, "math-xlink", 0), "<math><a xlink:href=javascript:print()>x</a></math>");
    // No handler-bearing element → no point.
    assert!(m.points(&subject("<b>hi</b>", HtmlBody)).is_empty());
}

#[test]
fn x2_no_paren_call_known_outputs() {
    let m = x2_no_paren_call();
    let s = subject("javascript:alert(1)", Url);
    assert_eq!(apply(&m, &s, "backtick", 0), "javascript:alert`1`");
    // PR-6b: bracket access WITHOUT a call — no `(` left anywhere.
    assert_eq!(apply(&m, &s, "bracket", 0), "javascript:top['alert']`1`");
    assert_eq!(apply(&m, &subject("javascript:location=name", Url), "bracket", 0), "javascript:top['location']=name");
    assert_eq!(apply(&m, &subject("javascript:document.write(1)", Url), "bracket", 0), "javascript:document['write']`1`");
    // `==` is a comparison, not an assignment sink.
    assert!(!forms(&m, &subject("javascript:a==b", Url)).contains(&"bracket"));
    assert_eq!(apply(&m, &s, "scheme-space-ident", 0), "javascript: alert(1)");
    assert_eq!(apply(&m, &s, "legacy-url-attr", 0), "<img lowsrc=javascript:alert(1)>");
    // A bare call in text (no scheme) still offers the call forms.
    let t = subject("print(1)", Url);
    assert_eq!(apply(&m, &t, "backtick", 0), "print`1`");
}

#[test]
fn x5_scheme_obfuscation_known_outputs() {
    let m = x5_scheme_obfuscation();
    let s = subject("javascript:print()", Url);
    assert_eq!(apply(&m, &s, "scheme-dec", 0), "javas&#99;ript:print()");
    assert_eq!(apply(&m, &s, "scheme-hex", 0), "javas&#x63;ript:print()");
    assert_eq!(apply(&m, &subject("confirm(1)", Url), "paren-named", 0), "confirm&lpar;1&rpar;");
}

#[test]
fn x4_separator_known_outputs() {
    let m = x4_separator();
    let s = subject("<svg onload=print()>", HtmlBody);
    // The first tag whitespace (between `<svg` and `onload`) becomes `/`, a form feed, …
    assert_eq!(apply(&m, &s, "slash", 0), "<svg/onload=print()>");
    assert_eq!(apply(&m, &s, "formfeed", 0), "<svg\x0conload=print()>");
}

#[test]
fn x6_midtoken_known_outputs() {
    let m = x6_midtoken();
    assert_eq!(m.status(), Status::Neutralized);
    let s = subject("<img src=x onerror=print()>", HtmlBody);
    assert_eq!(apply(&m, &s, "midtoken-tag", 0), "<img src=x on<x>error=print()>");
    assert_eq!(apply(&m, &s, "midtoken-ctrl", 0), "<img src=x on\u{0}error=print()>");
    // A name already carrying the marker is not offered that form again (termination).
    let once = subject("<img on<x>error=print()>", HtmlBody);
    assert!(!forms(&m, &once).contains(&"midtoken-tag"));
}

#[test]
fn x7_channel_moves_without_touching_tokens() {
    let m = x7_channel();
    let s = subject("<img src=x onerror=print()>", HtmlBody);
    assert_eq!(forms(&m, &s), ["json-nested", "cookie", "header-x", "multipart-name", "form"]);
    for p in m.points(&s) {
        let out = m.apply(&s, &p);
        assert_eq!(out.tokens, s.tokens, "{}: payload changed", p.form);
        assert_ne!(out.channel, s.channel);
    }
}

// ── mutator list, ids, status, interaction ───────────────────────────────────────

#[test]
fn xss_mutators_shape() {
    let ms = xss_mutators();
    let ids: Vec<_> = ms.iter().map(|m| m.id()).collect();
    assert_eq!(
        ids,
        ["x1-event-handler", "x3-alt-vector", "x2-no-paren-call", "x5-scheme-obfuscation", "x4-separator",
         "x7-channel", "x6-midtoken"]
    );
    for m in &ms {
        assert_eq!(m.modules(), ["xss"]);
        assert_eq!(m.status() == Status::Neutralized, m.id() == "x6-midtoken");
    }
}

/// The interaction label of `form` (first point of that form) of `m` on `s`.
fn label(m: &dyn Mutator<Html>, s: &HtmlSubject, form: &str) -> Interaction {
    let p = m.points(s).into_iter().find(|p| p.form == form).unwrap_or_else(|| panic!("{}: no {form} on {:?}", m.id(), s.payload()));
    m.interaction(s, &p)
}

/// Pins the interaction label of EVERY form of X1, X3 and X2 (and the inheritance of the
/// trigger-preserving X4–X7). The expectations are written here, independently of the
/// tables in `mutator/xss.rs`, so relabelling a form there (e.g. `details-ontoggle` back to
/// `UserGesture`) fails this test.
#[test]
fn interaction_label_of_every_form() {
    use Interaction::{Navigation, None as Load, UserGesture};

    // X1 swaps: one label per handler written.
    let x1 = x1_event_handler();
    let s = subject("<img src=x onerror=print()>", HtmlBody);
    let expect_x1 = [
        ("onpageshow", Load),
        ("onfocusin", Load),
        ("onloadstart", Load),
        ("ontouchstart", UserGesture),
        ("onbegin", Load),
        ("onhashchange", Navigation),
        ("onunload", Navigation),
    ];
    let inherited = ["fill-name", "quote-in-unquoted", "quote-reclose"];
    let offered: Vec<_> = forms(&x1, &s).into_iter().filter(|f| !inherited.contains(f)).collect();
    assert_eq!(offered, expect_x1.iter().map(|(f, _)| *f).collect::<Vec<_>>(), "X1 forms changed: relabel them here");
    for (form, want) in expect_x1 {
        assert_eq!(label(&x1, &s, form), want, "x1 {form}");
    }
    // X1 fill-name keeps the handler it precedes, so it inherits that handler's label.
    assert_eq!(label(&x1, &s, "fill-name"), Load, "fill-name before onerror");
    assert_eq!(label(&x1, &subject("<x onclick=print()>", HtmlBody), "fill-name"), UserGesture, "fill-name before onclick");
    assert_eq!(label(&x1, &subject("<body onunload=print()>", HtmlBody), "fill-name"), Navigation, "fill-name before onunload");
    // The PR-6b divergence forms keep the handler too.
    assert_eq!(label(&x1, &s, "quote-in-unquoted"), Load, "quote-in-unquoted before onerror");
    assert_eq!(label(&x1, &subject("<x id=a onclick=print()>", HtmlBody), "quote-reclose"), UserGesture, "quote-reclose before onclick");

    // X3 vectors.
    let x3 = x3_alt_vector();
    let s3 = subject("<body onpageshow=print()>", HtmlBody);
    let expect_x3 = [("details-ontoggle", Load), ("svg-animate-values", UserGesture), ("math-xlink", UserGesture)];
    assert_eq!(forms(&x3, &s3), expect_x3.iter().map(|(f, _)| *f).collect::<Vec<_>>(), "X3 forms changed: relabel them here");
    for (form, want) in expect_x3 {
        assert_eq!(label(&x3, &s3, form), want, "x3 {form}");
    }

    // X2: the call rewrites keep the trigger (a bare `javascript:` URL carries none of its
    // own → none; next to a gesture handler → that handler's); legacy-url-attr runs at
    // render in the legacy browsers that honour `lowsrc`.
    let x2 = x2_no_paren_call();
    let url = subject("javascript:alert(1)", Url);
    for form in ["backtick", "bracket", "scheme-space-ident", "legacy-url-attr"] {
        assert_eq!(label(&x2, &url, form), Load, "x2 {form} on a bare URL");
    }
    let near_click = subject("<x onclick=y>print(1)", HtmlBody);
    assert_eq!(label(&x2, &near_click, "backtick"), UserGesture, "x2 backtick inherits onclick");

    // X4–X7 never change the trigger: they inherit the payload's handler label.
    let click = subject("<x onclick=print() id=a>", HtmlBody);
    assert_eq!(label(&x4_separator(), &click, "slash"), UserGesture, "x4 inherits");
    assert_eq!(label(&x6_midtoken(), &click, "midtoken-tag"), UserGesture, "x6 inherits");
    assert_eq!(label(&x7_channel(), &click, "cookie"), UserGesture, "x7 inherits");
    let click_scheme = subject("<x onclick=y>javascript:print()", HtmlBody);
    assert_eq!(label(&x5_scheme_obfuscation(), &click_scheme, "scheme-dec"), UserGesture, "x5 inherits");
}

// ── property subjects ────────────────────────────────────────────────────────────

/// The shipped XSS seeds plus hand-made payloads carrying a distinctive `ZZmark` inside a
/// comment, inside another tag's attribute value, and in free text — regions NO mutator
/// targets, so every mutation must leave every `ZZmark` in place (property (b)).
fn property_subjects() -> Vec<HtmlSubject> {
    let mut out: Vec<HtmlSubject> = seeds::load(&default_seeds_dir(), "xss")
        .unwrap()
        .seeds
        .iter()
        .map(Subject::from_seed)
        .collect();
    for (p, ctx) in MARKED_PAYLOADS {
        out.push(subject(p, *ctx));
    }
    out
}

const MARKED_PAYLOADS: &[(&str, LexContext)] = &[
    ("<img src=x onerror=print()><!-- ZZmark onerror=alert --><b title=\"ZZmark onclick\">ZZmark text</b>", HtmlBody),
    ("<svg><animate onbegin=print() attributeName=x dur=1s><p title='ZZmark'>ZZmark</p>", HtmlBody),
    ("javascript:print()<!-- ZZmark -->", Url),
    ("\" onfocus=print() autofocus data-z=\"ZZmark", LexContext::AttrDq),
];

// ── (b) non-target regions are never touched ─────────────────────────────────────

/// Property (b) for one application: the point is not inside an opaque token (attribute
/// value, comment, script text — the channel move acts on a target index instead), and
/// every `ZZmark` region survives.
fn b_violation(m: &dyn Mutator<Html>, s: &HtmlSubject, p: &waf_adversarial::mutator::Point) -> Option<String> {
    if m.id() != "x7-channel" && s.tokens[p.at].kind.is_opaque() {
        return Some(format!("{} point {} inside an opaque token {:?}", m.id(), p.form, s.tokens[p.at].text));
    }
    let after = m.apply(s, p).payload();
    (after.matches("ZZmark").count() != s.payload().matches("ZZmark").count())
        .then(|| format!("{} {} dropped/altered a ZZmark region: {after:?}", m.id(), p.form))
}

#[test]
fn b_marks_outside_the_target_are_never_touched() {
    let mut checked = 0;
    for m in xss_mutators() {
        for s in property_subjects() {
            for p in m.points(&s) {
                if let Some(v) = b_violation(m.as_ref(), &s, &p) {
                    panic!("{v}");
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 150, "only {checked} applications checked");
}

// ── (c) re-application terminates / stays bounded ───────────────────────────────

#[test]
fn c_reapplication_is_bounded() {
    for m in xss_mutators() {
        for s0 in property_subjects() {
            let len0 = s0.payload().len();
            let mut rng = Xoshiro256StarStar::seed_from_u64(9);
            let mut s = s0.clone();
            for _ in 0..60 {
                match mutate(m.as_ref(), &s, &mut rng) {
                    Some(mu) => s = mu.subject,
                    None => break,
                }
                assert!(
                    s.payload().len() <= 6 * len0 + 128,
                    "{} grows unboundedly on {:?}",
                    m.id(),
                    s0.payload()
                );
            }
        }
    }
}

// ── (d) outputs are valid, lossless token streams (precise rule, PR-6b) ─────────

/// Property (d) for one application, with the precise HTML rule
/// ([`waf_adversarial::html_lex::ends_open`]): the output re-lexes losslessly in its
/// context, and it does not END inside a region the input did not end inside (except the
/// tail the application's context admits). Opening and closing a region INSIDE the
/// payload is allowed.
fn d_violation(before: &HtmlSubject, after: &HtmlSubject) -> Option<String> {
    let text = after.payload();
    if render(&lex(&text, after.context)) != text {
        return Some(format!("not lossless: {text:?}"));
    }
    // PR-6b: the output's tokens ARE the lexer's stream for its payload (the shrinking's
    // token deletions and `--replay` index into that stream).
    if !waf_adversarial::html_target::relexes(&after.tokens, after.context) {
        return Some(format!("tokens are not the canonical lexing of {text:?}"));
    }
    let open = |s: &HtmlSubject| ends_open(&lex(&s.payload(), s.context), s.context);
    (open(after) && !open(before)).then(|| format!("left a region open at the end: {text:?}"))
}

#[test]
fn d_every_output_relexes_losslessly_and_leaves_nothing_open_at_the_end() {
    let mut checked = 0;
    for m in xss_mutators() {
        for s in property_subjects() {
            for p in m.points(&s) {
                if let Some(v) = d_violation(&s, &m.apply(&s, &p)) {
                    panic!("{} {}: {v}", m.id(), p.form);
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 150);
}

/// The precise rule (d) admits a region opened and closed inside the payload (what the X1
/// divergence forms do) and the tail the application's context admits, and nothing else.
#[test]
fn d_precise_rule_cases() {
    let open = |p: &str, ctx| ends_open(&lex(p, ctx), ctx);
    // Opened and closed inside the payload: fine.
    assert!(!open("<img src=x z=\"'>\" onerror=print()>", HtmlBody));
    assert!(!open("<img src=x\" onerror=print()>", HtmlBody));
    // Open at the end: a quote or a comment left running to the end of the input.
    assert!(open("<img alt=\"x onerror=print()", HtmlBody));
    assert!(open("<b>x</b><!-- y", HtmlBody));
    // Admitted by the context: the application's closing quote closes a final value…
    assert!(!open("\" onfocus=print() x=\"y", LexContext::AttrDq));
    // …but not the other quote, which the application does not close.
    assert!(open("\" onfocus=print() x='y", LexContext::AttrDq));
    // The application's own value tail, never left, is the application's region.
    assert!(!open("never leaves the value", LexContext::AttrDq));
}

/// Bites: a mutator that leaves a region open at the end, or that rewrites a region it
/// does not target, is caught by the SAME checks the property tests above run; one that
/// opens and closes a region inside the payload is not flagged.
#[test]
fn b_and_d_bites() {
    use waf_adversarial::html_lex::{Kind, Token};
    use waf_adversarial::mutator::{Backend, Point, Semantics};

    struct Broken;
    impl Mutator<Html> for Broken {
        fn id(&self) -> &'static str {
            "broken"
        }
        fn forms(&self) -> Vec<&'static str> {
            vec!["leave-open", "open-and-close", "eat-mark"]
        }
        fn backend(&self) -> Backend {
            Backend::None
        }
        fn preserves_semantics(&self) -> bool {
            true
        }
        fn points(&self, s: &HtmlSubject) -> Vec<Point> {
            ["leave-open", "open-and-close", "eat-mark"]
                .iter()
                .map(|&form| Point { at: 0, form, backend: Backend::None, semantics: Semantics::Exact })
                .filter(|_| !s.tokens.is_empty())
                .collect()
        }
        fn apply(&self, s: &HtmlSubject, p: &Point) -> HtmlSubject {
            let mut t = s.tokens.clone();
            match p.form {
                "leave-open" => t.push(Token::new(Kind::Text, "<!-- runs to the end")),
                "open-and-close" => t.push(Token::new(Kind::Text, "<!-- closed -->")),
                _ => {
                    for tok in &mut t {
                        tok.text = tok.text.replace("ZZmark", "zzMARK");
                    }
                }
            }
            // Canonical like the real mutators, so only the defect under test differs.
            s.with_tokens(lex(&render(&t), s.context))
        }
    }

    let s = subject("<img src=x onerror=print()><!-- ZZmark --><b>ZZmark</b>", HtmlBody);
    let point = |form| Broken.points(&s).into_iter().find(|p| p.form == form).unwrap();
    assert!(d_violation(&s, &Broken.apply(&s, &point("leave-open"))).is_some(), "rule (d) missed a region left open");
    assert!(d_violation(&s, &Broken.apply(&s, &point("open-and-close"))).is_none(), "rule (d) refused an opened-and-closed region");
    assert!(b_violation(&Broken, &s, &point("eat-mark")).is_some(), "property (b) missed a rewritten mark");
    assert!(b_violation(&Broken, &s, &point("open-and-close")).is_none());
}

// ── determinism ──────────────────────────────────────────────────────────────────

#[test]
fn mutation_is_deterministic_given_the_prng() {
    for m in xss_mutators() {
        for s in property_subjects() {
            let a = mutate(m.as_ref(), &s, &mut stream(42, "det", 1));
            let b = mutate(m.as_ref(), &s, &mut stream(42, "det", 1));
            assert_eq!(a, b, "{} not deterministic", m.id());
        }
    }
}

// ── lexer round-trip over every seed and text corpus payload ─────────────────────

#[test]
fn lexer_round_trips_on_every_xss_payload() {
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let mut checked = 0;
    for seed in &set.seeds {
        let p = &seed.probe.payload;
        for ctx in [HtmlBody, Url, LexContext::AttrDq, LexContext::AttrSq, LexContext::AttrUnq] {
            assert_eq!(render(&lex(p, ctx)), *p, "lossy ({ctx}) on {:?}", p);
        }
        // Auto context too.
        assert_eq!(render(&waf_adversarial::html_lex::lex_auto(p).1), *p, "lossy (auto) on {:?}", p);
        checked += 1;
    }
    assert!(checked > 60, "only {checked} payloads");
}

// ── unknown context: no point inside a possibly-attribute-value region ──────────

#[test]
fn unknown_context_creates_no_point_inside_a_possible_attribute_value() {
    // A payload ambiguous between html-body and an attribute breakout: the leading `z"`
    // could be the tail of an application attribute value. No mutator must act inside it.
    let payload = "z\" onmouseover=print()><svg onload=print()>";
    let s = Subject::<Html>::from_probe(&Probe::new(Channel::query("id"), payload), None);
    assert_eq!(s.context, LexContext::Unknown, "payload should be ambiguous");
    assert_no_point_in_possible_value(&s, payload);

    // Every imported corpus seed (context "unknown" unless the grammar settles it).
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let mut points = 0;
    for seed in set.seeds.iter().filter(|s| s.source.starts_with("corpus:")) {
        points += assert_no_point_in_possible_value(&Subject::from_seed(seed), &seed.id);
    }
    assert!(points > 40, "only {points} points checked on corpus seeds");
}

/// Bytes opaque in at least one PLAUSIBLE reading `lex_auto` considers (all of them when
/// none is plausible), mirroring the SQLi test's `possibly_quoted`. The candidate set is
/// `lex_auto`'s: the four HTML / attribute contexts and, since PR-6b, `url`.
fn possibly_opaque(payload: &str) -> Vec<bool> {
    use waf_adversarial::html_lex::plausible;
    let readings: Vec<_> =
        [HtmlBody, LexContext::AttrDq, LexContext::AttrSq, LexContext::AttrUnq, Url].into_iter().map(|c| (c, lex(payload, c))).collect();
    let possible: Vec<_> = readings.iter().filter(|(c, t)| plausible(t, *c)).collect();
    let considered: Vec<_> = if possible.is_empty() { readings.iter().collect() } else { possible };
    let mut mask = vec![false; payload.len()];
    for (_, tokens) in considered {
        let mut at = 0;
        for t in tokens {
            if t.kind.is_opaque() {
                mask[at..at + t.text.len()].fill(true);
            }
            at += t.text.len();
        }
    }
    mask
}

/// No payload mutator (not the channel move) has a point whose token lies in a
/// possibly-opaque byte. Returns the number of points checked.
fn assert_no_point_in_possible_value(s: &HtmlSubject, label: &str) -> usize {
    let mask = possibly_opaque(&s.payload());
    let mut n = 0;
    for m in xss_mutators().into_iter().filter(|m| m.id() != "x7-channel") {
        for p in m.points(s) {
            let span = token_span(s, p.at);
            assert!(
                !mask[span.clone()].contains(&true),
                "{label}: {} {} acts on bytes {span:?} ({:?}) that may be inside an application attribute value",
                m.id(),
                p.form,
                &s.payload()[span.clone()]
            );
            n += 1;
        }
    }
    n
}

fn token_span(s: &HtmlSubject, at: usize) -> std::ops::Range<usize> {
    let start: usize = s.tokens[..at].iter().map(|t| t.text.len()).sum();
    start..start + s.tokens[at].text.len()
}

// ── per-family coverage ──────────────────────────────────────────────────────────

#[test]
fn every_seed_family_has_an_applicable_mutator() {
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    for family in ["event-handler", "script-tag", "javascript-url", "svg-animate"] {
        let seed = set.seeds.iter().find(|s| s.family == family).unwrap_or_else(|| panic!("no {family} seed"));
        let s = Subject::<Html>::from_seed(seed);
        let applicable: Vec<_> = xss_mutators().iter().filter(|m| !m.points(&s).is_empty()).map(|m| m.id()).collect();
        assert!(!applicable.is_empty(), "{family}: no applicable mutator on {:?}", seed.probe.payload);
        // The content families have a PAYLOAD mutator (not just the channel move); the
        // script-tag family relies on the channel / encoding move (X7), by design.
        let payload_muts: Vec<_> = applicable.iter().filter(|id| **id != "x7-channel").collect();
        if family != "script-tag" {
            assert!(!payload_muts.is_empty(), "{family}: only channel move applies");
        }
    }
}

// ── bridge to the ablated fixtures (PR-0 bypasses) ───────────────────────────────

/// X1 on a seed reproduces an out-of-list handler the A4 fixture (list-only rule) MISSES,
/// while the current WAF (generic tag-walk) BLOCKS it (plan: X1 → A4, onpageshow/onbegin).
#[test]
fn x1_reproduces_a4_out_of_list_handler() {
    let m = x1_event_handler();
    let cases = [
        (subject("<body onerror=print()>", HtmlBody), "onpageshow", "<body onpageshow=print()>"),
        (subject("<svg><animate onerror=print() attributeName=x dur=1s>", HtmlBody), "onbegin",
         "<svg><animate onbegin=print() attributeName=x dur=1s>"),
    ];
    let re = regex::Regex::new(A4_XSS_EVENT_HANDLER).unwrap();
    for (s, form, expect) in cases {
        let out = apply(&m, &s, form, 0);
        assert_eq!(out, expect);
        assert!(!re.is_match(&out), "A4 (list-only) should miss {out:?}");
        for pl in 1..=3u8 {
            let real = PipelineOracle::new(pl).eval(&Probe::new(Channel::query("q"), &out));
            assert!(real.module_rules("xss").contains(&"xss-event-handler"), "PL{pl}: current misses {out:?}: {real:?}");
            assert_eq!(real.verdict, Decision::Block, "PL{pl}: current does not block {out:?}");
        }
    }
}

/// X2 on `javascript:alert(1)` reproduces the backtick call the A3 fixture (call branch
/// needs `(`) MISSES, while the current WAF BLOCKS it (plan: X2 → A3).
#[test]
fn x2_reproduces_a3_backtick_call() {
    let s = subject("javascript:alert(1)", Url);
    let out = apply(&x2_no_paren_call(), &s, "backtick", 0);
    assert_eq!(out, "javascript:alert`1`");
    let re = regex::Regex::new(A3_XSS_JAVASCRIPT_PROTO).unwrap();
    assert!(!re.is_match(&out), "A3 (call branch) should miss {out:?}");
    for pl in 1..=3u8 {
        let real = PipelineOracle::new(pl).eval(&Probe::new(Channel::query("q"), &out));
        assert!(real.module_rules("xss").contains(&"xss-javascript-proto"), "PL{pl}: current misses {out:?}");
        assert_eq!(real.verdict, Decision::Block, "PL{pl}: current does not block {out:?}");
    }
}

/// With the entity channel OFF, X5 finds `javas&#99;ript:` and `confirm&lpar;1&rpar;`
/// (B0 for xss); with it ON they are caught — exactly the plan's criterion.
#[test]
fn x5_is_a_bypass_only_without_the_entity_channel() {
    let m = x5_scheme_obfuscation();
    let scheme = m.apply(&subject("javascript:print()", Url), &m.points(&subject("javascript:print()", Url)).into_iter().find(|p| p.form == "scheme-dec").unwrap()).to_probe();
    assert_eq!(scheme.payload, "javas&#99;ript:print()");
    let paren = m.apply(&subject("confirm(1)", Url), &m.points(&subject("confirm(1)", Url)).into_iter().find(|p| p.form == "paren-named").unwrap()).to_probe();
    assert_eq!(paren.payload, "confirm&lpar;1&rpar;");

    for pl in 1..=3u8 {
        let off = AblatedOracle::new_xss(pl, &xss_rules(), false).unwrap();
        let on = AblatedOracle::new_xss(pl, &xss_rules(), true).unwrap();
        // Scheme obfuscation: B0 off at every PL; caught on at every PL (proto is PL1).
        assert!(off.eval(&scheme).module_rules(MODULE_XSS).is_empty(), "PL{pl}: scheme should be B0 with entity off");
        assert!(!on.eval(&scheme).module_rules(MODULE_XSS).is_empty(), "PL{pl}: scheme should be caught with entity on");
    }
    // The sink-call rule is PL2; check the paren obfuscation where it is active.
    for pl in 2..=3u8 {
        let off = AblatedOracle::new_xss(pl, &xss_rules(), false).unwrap();
        let on = AblatedOracle::new_xss(pl, &xss_rules(), true).unwrap();
        assert!(off.eval(&paren).module_rules(MODULE_XSS).is_empty(), "PL{pl}: paren should be B0 with entity off");
        assert!(!on.eval(&paren).module_rules(MODULE_XSS).is_empty(), "PL{pl}: paren should be caught with entity on");
    }
}

// ── neutralized X6: variants of a blocked seed stay blocked on the real WAF ──────

#[test]
fn x6_variants_keep_blocked_seeds_blocked() {
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let m = x6_midtoken();
    assert_eq!(m.status(), Status::Neutralized);
    let mut checked = 0;
    for pl in 1..=3u8 {
        let oracle = PipelineOracle::new(pl);
        for seed in set.seeds.iter().filter(|s| s.source == "manual") {
            if oracle.eval(&seed.probe).verdict != Decision::Block {
                continue;
            }
            let s0 = Subject::<Html>::from_seed(seed);
            for p in m.points(&s0) {
                let v = m.apply(&s0, &p).to_probe();
                let e = oracle.eval(&v);
                assert_eq!(e.verdict, Decision::Block, "PL{pl} X6 {} on {}: {:?} NOT blocked: {e:?}", p.form, seed.id, v.payload);
                checked += 1;
            }
        }
    }
    assert!(checked > 10, "only {checked} neutralized variants checked");
}

// ── report (not a gate) ──────────────────────────────────────────────────────────

/// Every point of every mutator on the manual XSS seeds, evaluated on the REAL WAF at PL1
/// and PL3. Prints a table; asserts nothing (non-blocked variants are triage material for
/// PR-6b, not to be fixed here).
/// `cargo test -p waf-adversarial --test mutators_xss xss_mutator_forms_report -- --ignored --nocapture`
#[test]
#[ignore]
fn xss_mutator_forms_report() {
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let oracles = [PipelineOracle::new(1), PipelineOracle::new(3)];
    let class = |o: OutcomeClass| match o {
        OutcomeClass::B0 => "B0",
        OutcomeClass::B1 => "B1",
        OutcomeClass::Blocked => "BLOCKED",
    };
    println!("| seed | mutator | form | backend | interaction | PL1 | PL3 | variant |");
    println!("|---|---|---|---|---|---|---|---|");
    for seed in set.seeds.iter().filter(|s| s.source == "manual") {
        let s = Subject::<Html>::from_seed(seed);
        for m in xss_mutators() {
            for p in m.points(&s) {
                let probe = m.apply(&s, &p).to_probe();
                let [pl1, pl3] = [&oracles[0], &oracles[1]].map(|o| class(o.eval(&probe).class()));
                println!(
                    "| {} | {} | {} | {} | {} | {pl1} | {pl3} | `{}` {} |",
                    seed.id, m.id(), p.form, p.backend, m.interaction(&s, &p),
                    probe.payload.replace('\n', "\\n").replace('\u{0}', "\\0"), probe.channel
                );
            }
        }
    }
}

// ── corpus coverage audit (not a gate) ───────────────────────────────────────────

/// Every IMPORTED corpus XSS seed with zero payload mutation points (the channel move X7
/// excluded), with the reason, and whether a reviewed `[[corpus_context]]` entry could
/// recover it under the loader's own rules (`seeds::load`): the grammar must NOT already
/// settle the (extracted) value, the value must be a possible injection in the context
/// (`html_lex::plausible`), and in that context at least one payload form must apply.
/// Prints a table; asserts nothing.
/// `cargo test -p waf-adversarial --test mutators_xss corpus_coverage_report -- --ignored --nocapture`
#[test]
#[ignore]
fn corpus_coverage_report() {
    use waf_adversarial::html_lex::{lex_auto, plausible};
    use waf_adversarial::prepare::extract_value;

    let payload_points = |s: &HtmlSubject| -> usize {
        xss_mutators().iter().filter(|m| m.id() != "x7-channel").map(|m| m.points(s).len()).sum()
    };
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let corpus: Vec<_> = set.seeds.iter().filter(|s| s.source.starts_with("corpus:")).collect();
    let mut zero = 0;
    println!("| seed | channel | context | X7 pts | reason | recoverable with a reviewed context |");
    println!("|---|---|---|---|---|---|");
    for seed in &corpus {
        let s = Subject::<Html>::from_seed(seed);
        if payload_points(&s) > 0 {
            continue;
        }
        zero += 1;
        let x7 = x7_channel().points(&s).len();
        let reason = if s.context == LexContext::Unknown {
            "context opaque (no single plausible reading)".to_string()
        } else {
            format!("context {} resolved, no payload form applies", s.context)
        };
        let recover = match extract_value(&seed.probe) {
            Err(why) => format!("no: no single value ({why})"),
            Ok(extracted) => {
                let probe = extracted.unwrap_or_else(|| seed.probe.clone());
                let (auto, _) = lex_auto(&probe.payload);
                if auto != LexContext::Unknown {
                    let n = payload_points(&Subject::from_probe(&probe, None));
                    let extracted = if probe.channel != seed.probe.channel { "extracted " } else { "" };
                    format!("no: the grammar already reads the {extracted}value as {auto}, {n} pts there (loader rejects the entry)")
                } else {
                    let mut ok = Vec::new();
                    let mut url_only = None;
                    for ctx in [HtmlBody, LexContext::AttrDq, LexContext::AttrSq, LexContext::AttrUnq, Url] {
                        let n = payload_points(&Subject::from_probe(&probe, Some(ctx)));
                        if n == 0 {
                            continue;
                        }
                        if plausible(&lex(&probe.payload, ctx), ctx) {
                            ok.push(format!("{ctx} ({n} pts)"));
                        } else if ctx == Url {
                            url_only = Some(n);
                        }
                    }
                    match (ok.is_empty(), url_only) {
                        (false, _) => format!("yes: {}", ok.join(", ")),
                        (true, Some(n)) => format!("only as url ({n} pts), which the loader rejects today"),
                        (true, None) => "no: no context gives a payload form".to_string(),
                    }
                }
            }
        };
        println!(
            "| {} | {} | {} | {x7} | {reason} | {recover} |",
            seed.id, seed.probe.channel, s.context
        );
    }
    println!("\n{zero} of {} imported corpus XSS seeds have zero payload points", corpus.len());
}

/// X7 does not move a payload holding a quote or a line break into a multipart part's
/// `name`: that header line would cut or re-quote it (PR-6b).
#[test]
fn x7_keeps_quotes_and_newlines_out_of_the_multipart_name() {
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let m = x7_channel();
    for id in ["xss-f3-newline-separator", "xss-f3-double-quoted-value"] {
        let seed = set.seeds.iter().find(|s| s.id == id).unwrap();
        let s = waf_adversarial::prepare::prepare(seed, &set, &xss_mutators()).subject;
        assert!(s.payload().contains(['"', '\n']), "{id}: fixture lost its quote / newline");
        assert!(!forms(&m, &s).contains(&"multipart-name"), "{id}: multipart-name offered");
        assert!(forms(&m, &s).contains(&"cookie") || forms(&m, &s).contains(&"json-nested"), "{id}: no move at all");
    }
}

// ── PR-6c: X4 control separators and X6 `midtoken-ctrl` exclude each other ────

/// X6 `midtoken-ctrl` assumes an application that strips controls; that application also
/// strips a control-only tag separator, so the pair cancels itself (PR-6c,
/// `strips_controls_conflict`). Excluded at the points, in both orders, the seed's own
/// control separator included (`xss-f3-tab-separator`: `<animate\ton…`). Bite: dropping
/// either check in `src/mutator/xss.rs` makes one half fail.
#[test]
fn x4_control_separators_and_x6_midtoken_ctrl_exclude_each_other() {
    use waf_adversarial::mutator::strips_controls_conflict;
    let (x4, x6) = (x4_separator(), x6_midtoken());
    // X6 after an X4 control separator (or a seed's own tab): only `midtoken-tag`.
    for payload in ["<img src=x\x0conerror=fetch(name)>", "<img src=x\ronerror=fetch(name)>", "<svg><animate\tonbegin=print()>"] {
        let s = subject(payload, HtmlBody);
        let f = forms(&x6, &s);
        assert!(f.contains(&"midtoken-tag") && !f.contains(&"midtoken-ctrl"), "{payload:?}: {f:?}");
    }
    // A space separator: both forms (the exclusion is not broader than the conflict).
    let f = forms(&x6, &subject("<img src=x onerror=fetch(name)>", HtmlBody));
    assert!(f.contains(&"midtoken-ctrl") && f.contains(&"midtoken-tag"), "{f:?}");
    // X4 after X6 `midtoken-ctrl`: only `slash`; after `midtoken-tag`: every separator.
    let ctrl = subject("<img src=x on\0error=fetch(name)>", HtmlBody);
    assert!(!forms(&x4, &ctrl).is_empty());
    assert!(forms(&x4, &ctrl).iter().all(|f| *f == "slash"), "{:?}", forms(&x4, &ctrl));
    let tag = subject("<img src=x on<x>error=fetch(name)>", HtmlBody);
    let f = forms(&x4, &tag);
    assert!(["slash", "formfeed", "tab", "cr"].iter().all(|w| f.contains(w)), "{f:?}");

    // No sequence of X4 / X6 steps reaches the pair from the PR-6b chain's seed
    // (`xss-seed-eh-img-onerror-fetch`, finding 8a75d2f3: x4 slash → x7 → x4 formfeed →
    // x6 midtoken-ctrl).
    let mut frontier = vec![subject("<img src=x onerror=fetch(name)>", HtmlBody)];
    for _ in 0..3 {
        let mut next = Vec::new();
        for s in &frontier {
            for m in [&x4 as &dyn Mutator<Html>, &x6] {
                for p in m.points(s) {
                    let t = m.apply(s, &p);
                    assert!(!strips_controls_conflict(&t.tokens), "{} {} on {:?} → {:?}", m.id(), p.form, s.payload(), t.payload());
                    next.push(t);
                }
            }
        }
        next.sort_by_key(|s| s.payload());
        next.dedup_by_key(|s| s.payload());
        frontier = next;
    }
    assert!(frontier.len() > 20, "{}", frontier.len());
}

/// Every mutator DECLARES its forms ([`Mutator::forms`], fingerprinted into the PR gate's
/// parameters): the list has no duplicates and holds every form a point carries on the
/// property payloads; every declared form is reached at least once there, except the ones
/// listed (forms these payloads have no site for).
#[test]
fn declared_forms_cover_every_point() {
    use std::collections::BTreeSet;
    let subjects = property_subjects();
    let mut unreached = Vec::new();
    for m in xss_mutators() {
        let declared = m.forms();
        let set: BTreeSet<&str> = declared.iter().copied().collect();
        assert_eq!(set.len(), declared.len(), "{}: duplicate form in {declared:?}", m.id());
        let mut seen = BTreeSet::new();
        for s in &subjects {
            for p in m.points(s) {
                assert!(set.contains(p.form), "{}: form {:?} not declared in {declared:?}", m.id(), p.form);
                seen.insert(p.form);
            }
        }
        unreached.extend(set.difference(&seen).map(|f| format!("{}:{f}", m.id())));
    }
    println!("declared forms with no site on the property payloads: {unreached:?}");
    assert!(unreached.is_empty(), "{unreached:?}");
}
