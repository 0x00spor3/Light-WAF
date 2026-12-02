// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The XSS engine hooks (`html_target`, PR-6b step 1): validity of a reduction, attack
//! features and the de-mutated witness, the XSS skeleton, the trigger (interaction +
//! setup) computed from the payload, and the two shrinking invariants on a real XSS hit.
//!
//! Payloads come from the corpus cases and the seed files, by id; every variant is built
//! by a mutator or a token deletion, so no payload text lives in this file.

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use ablated_rules::table_a4;
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::html_lex::{lex, Kind, LexContext};
use waf_adversarial::html_target::{demutate, features, payload_backends, skeleton_of, trigger, valid_reduction};
use waf_adversarial::mutator::{
    x1_event_handler, x2_no_paren_call, x4_separator, x5_scheme_obfuscation, x6_midtoken, xss_mutators, Backend, Html,
    Interaction, Mutator, Subject,
};
use waf_adversarial::outcome_class::{Class, Outcome};
use waf_adversarial::prepare::prepare;
use waf_adversarial::search::{Cache, Hit};
use waf_adversarial::seeds::{self, Seed, SeedSet};
use waf_adversarial::shrink::{apply_deletions, shrink, Feature, ShrinkConfig, Shrunk};
use waf_adversarial::target::SetupState;
use waf_adversarial::{AblatedOracle, Oracle};

type S = Subject<Html>;

fn set() -> SeedSet {
    seeds::load(&default_seeds_dir(), "xss").unwrap()
}

fn seed<'a>(set: &'a SeedSet, id: &str) -> &'a Seed {
    set.seeds.iter().find(|s| s.id == id).unwrap_or_else(|| panic!("no XSS seed {id}"))
}

/// The seed (or imported corpus case) `id`, prepared as the search prepares it.
fn subject(set: &SeedSet, id: &str) -> S {
    prepare(seed(set, id), set, &xss_mutators()).subject
}

/// `s` after the first point of `form` of `m`.
fn via(m: &dyn Mutator<Html>, s: &S, form: &str) -> S {
    let p = m.points(s).into_iter().find(|p| p.form == form).unwrap_or_else(|| panic!("{}: no {form}", m.id()));
    m.apply(s, &p)
}

/// `s` without its attribute `name` (the name, its value and the separator before it).
fn without_attr(s: &S, name: &str) -> S {
    let i = s.tokens.iter().position(|t| t.kind == Kind::AttrName && t.text.eq_ignore_ascii_case(name)).unwrap();
    let mut del = vec![i - 1, i];
    let mut j = i + 1;
    if s.tokens.get(j).is_some_and(|t| t.kind == Kind::Eq) {
        del.extend([j, j + 1]);
        j += 2;
    }
    let _ = j;
    apply_deletions(s, &del).unwrap()
}

// ── validity of a reduction ──────────────────────────────────────────────────────

#[test]
fn reduction_validity_preserves_tag_and_attribute_structure() {
    let set = set();
    let s = subject(&set, "xss-event-handler-query");
    assert_eq!(s.context, LexContext::HtmlBody);
    let t = &s.tokens;
    let all: Vec<usize> = (0..t.len()).collect();
    let valid = |kept: &[usize]| valid_reduction(t, kept, s.context, true, 0);
    let idx = |k: Kind| t.iter().position(|x| x.kind == k).unwrap();
    assert!(valid(&all), "the untouched stream is valid");
    // A whole attribute (separator + name + `=` + value) can go.
    let (ws, name) = (idx(Kind::TagWhitespace), idx(Kind::AttrName));
    let keep = |del: &[usize]| all.iter().copied().filter(|i| !del.contains(i)).collect::<Vec<_>>();
    assert!(valid(&keep(&[ws, name, name + 1, name + 2])), "dropping a whole attribute");
    // Gluing the tag name to an attribute name, or an `=` that loses its value, is not.
    assert!(!valid(&keep(&[ws])), "tag name glued to the attribute name");
    assert!(!valid(&keep(&[name + 2])), "`=` without its value");
    assert!(!valid(&keep(&[name])), "a value without its name");
    // A tag that loses its `>` is left open.
    assert!(!valid(&keep(&[idx(Kind::TagEnd)])), "tag left without its `>`");
    // Separators only is nothing.
    assert!(!valid(&[ws]));
}

#[test]
fn reduction_validity_applies_the_precise_rule_d() {
    // A quoted value of the payload, reduced so that it would run to the end: deleting
    // everything after the start of a quoted value's token is impossible (a token is
    // atomic), so check the rule directly on the X1 divergence form that opens and closes
    // a quoted filler: kept whole it is valid; the stream minus the filler's value
    // (`z=` then the handler) is not.
    let set = set();
    let s = via(&x1_event_handler(), &subject(&set, "xss-event-handler-query"), "quote-reclose");
    let t = &s.tokens;
    let all: Vec<usize> = (0..t.len()).collect();
    assert!(valid_reduction(t, &all, s.context, true, 0));
    let value = t.iter().position(|x| matches!(x.kind, Kind::AttrValueDq { .. })).unwrap();
    let kept: Vec<usize> = all.iter().copied().filter(|&i| i != value).collect();
    assert!(!valid_reduction(t, &kept, s.context, true, 0));
}

// ── attack features and witness ──────────────────────────────────────────────────

#[test]
fn features_by_vector() {
    let set = set();
    let f = |id: &str| features(&subject(&set, id).tokens);
    use Feature::*;
    assert_eq!(f("xss-event-handler-query"), [HandlerCode]);
    assert_eq!(f("xss-seed-eh-breakout-onfocus"), [HandlerCode], "tag-less breakout handler");
    assert_eq!(f("xss-seed-script-location"), [ScriptElement]);
    assert_eq!(f("xss-f4-href-backtick-call"), [ScriptUrl]);
    assert_eq!(f("xss-seed-jsurl-location"), [ScriptUrl], "url context: the value itself");
    assert_eq!(f("xss-f4-svg-animate-values"), [ScriptUrl, AnimationUrl]);
    // An obfuscated scheme still is one (character references decoded).
    assert_eq!(features(&via(&x5_scheme_obfuscation(), &subject(&set, "xss-seed-jsurl-location"), "scheme-dec").tokens), [ScriptUrl]);
    // A tag with no handler, a `<script>` with no content, plain text: nothing.
    let no_handler = without_attr(&subject(&set, "xss-event-handler-query"), "onerror");
    assert_eq!(features(&no_handler.tokens), []);
    assert_eq!(f("xss-dangerous-tag-query"), []);
}

#[test]
fn witness_undoes_the_neutralized_evasions() {
    let set = set();
    let base = subject(&set, "xss-seed-eh-img-onerror-fetch");
    // X6 (mid-token tag / control in the handler name) and X4 (form feed, `/`) are undone.
    for (m, form) in [
        (&x6_midtoken() as &dyn Mutator<Html>, "midtoken-tag"),
        (&x6_midtoken(), "midtoken-ctrl"),
        (&x4_separator(), "formfeed"),
        (&x4_separator(), "tab"),
    ] {
        let evaded = via(m, &base, form);
        assert_ne!(evaded.payload(), base.payload());
        assert_eq!(demutate(&evaded), base.payload(), "{} {form}", m.id());
    }
    // X5 on a URL value: character references decoded.
    let url = subject(&set, "xss-seed-jsurl-print");
    let obf = via(&x5_scheme_obfuscation(), &url, "scheme-dec");
    assert_eq!(demutate(&obf), url.payload());
    // A technique that is NOT a neutralized evasion (an out-of-list handler) is kept.
    let swapped = via(&x1_event_handler(), &base, "onpageshow");
    assert_eq!(demutate(&swapped), swapped.payload());
}

#[test]
fn legacy_url_attribute_is_a_payload_assumption() {
    let set = set();
    let url = subject(&set, "xss-seed-jsurl-location");
    let legacy = via(&x2_no_paren_call(), &url, "legacy-url-attr");
    assert_eq!(payload_backends(&legacy.tokens), [Backend::LegacyBrowser]);
    assert_eq!(payload_backends(&url.tokens), []);
}

// ── skeleton ─────────────────────────────────────────────────────────────────────

/// `p` with `f` applied to every character OUTSIDE character references (`&…;`): a
/// reference's digits and name are not literals — changing them changes the character it
/// decodes to, and named references are case-sensitive.
fn outside_refs(p: &str, f: impl Fn(char) -> char) -> String {
    let mut out = String::with_capacity(p.len());
    let mut in_ref = false;
    for c in p.chars() {
        match c {
            '&' => in_ref = true,
            ';' if in_ref => in_ref = false,
            _ if in_ref && !(c.is_ascii_alphanumeric() || c == '#') => in_ref = false,
            _ => {}
        }
        out.push(if in_ref || c == ';' { c } else { f(c) });
    }
    out
}

/// Payloads that differ only in letter case, or only in literal digits, share the XSS
/// skeleton: on every manual seed and every imported corpus case the grammar reads.
#[test]
fn skeleton_ignores_literals_and_case() {
    let set = set();
    let mut checked = 0;
    for sd in &set.seeds {
        let s = prepare(sd, &set, &xss_mutators()).subject;
        if s.context == LexContext::Unknown {
            continue;
        }
        let p = s.payload();
        let sk = skeleton_of(&s.tokens);
        let upper = outside_refs(&p, |c| c.to_ascii_uppercase());
        let digits = outside_refs(&p, |c| if c.is_ascii_digit() { if c == '7' { '3' } else { '7' } } else { c });
        for variant in [upper, digits] {
            if variant == p {
                continue;
            }
            assert_eq!(skeleton_of(&lex(&variant, s.context)), sk, "{}: {variant:?}", sd.id);
            checked += 1;
        }
    }
    assert!(checked > 30, "only {checked} variants");
}

/// A change of technique changes it.
#[test]
fn skeleton_follows_the_technique() {
    let set = set();
    let base = subject(&set, "xss-seed-eh-img-onerror-fetch");
    let sk = |s: &S| skeleton_of(&s.tokens);
    for (m, form) in [
        (&x1_event_handler() as &dyn Mutator<Html>, "onpageshow"),
        (&x1_event_handler(), "fill-name"),
        (&x1_event_handler(), "quote-in-unquoted"),
        (&x4_separator(), "formfeed"),
        (&x6_midtoken(), "midtoken-tag"),
    ] {
        assert_ne!(sk(&via(m, &base, form)), sk(&base), "{} {form}", m.id());
    }
    let url = subject(&set, "xss-seed-jsurl-print");
    for form in ["scheme-dec", "paren-named"] {
        assert_ne!(sk(&via(&x5_scheme_obfuscation(), &url, form)), sk(&url), "x5 {form}");
    }
    assert_ne!(sk(&via(&x2_no_paren_call(), &url, "backtick")), sk(&url));
}

// ── trigger: interaction and setup, from the payload ─────────────────────────────

#[test]
fn trigger_from_the_payload() {
    let set = set();
    use Interaction::{Navigation, None as Load, UserGesture};
    use SetupState::{AppTag, Complete, Missing};
    let t = |s: &S| {
        let t = trigger(s);
        (t.interaction, t.setup)
    };
    let id = |i: &str| t(&subject(&set, i));
    // Setup present in the corpus / seed payload.
    assert_eq!(id("xss-f3-onfocusin-autofocus"), (Load, Complete), "onfocusin + autofocus + tabindex");
    assert_eq!(id("xss-f3-lock-details-ontoggle"), (Load, Complete), "<details open>");
    assert_eq!(id("xss-seed-eh-body-onpageshow"), (Load, Complete), "onpageshow on <body>");
    assert_eq!(id("xss-f3-svg-animate-onbegin"), (Load, Complete), "onbegin on <animate>");
    assert_eq!(id("xss-f3-slash-between-attrs"), (Load, Complete), "onloadstart on <video src>");
    assert_eq!(id("xss-event-handler-query"), (Load, Complete), "onerror on <img src>");
    assert_eq!(id("xss-f3-lock-custom-tag-onclick"), (UserGesture, Complete));
    assert_eq!(id("xss-seed-script-location"), (Load, Complete), "<script> with content");
    assert_eq!(id("xss-f4-href-backtick-call"), (UserGesture, Complete), "javascript: link");
    assert_eq!(id("xss-f4-iframe-src-import"), (Load, Complete), "javascript: frame source");
    // The application's element.
    assert_eq!(id("xss-seed-eh-breakout-onfocus"), (Load, AppTag), "tag-less breakout");
    assert_eq!(id("xss-seed-jsurl-location"), (Load, AppTag), "a URL the application reflects");
    // Missing: X1 renames the handler without adding its setup; a deletion drops it.
    let img = subject(&set, "xss-seed-eh-img-onerror-fetch");
    assert_eq!(t(&via(&x1_event_handler(), &img, "onpageshow")), (Load, Missing), "onpageshow on <img>");
    assert_eq!(t(&via(&x1_event_handler(), &img, "onfocusin")), (Load, Missing), "onfocusin without autofocus");
    assert_eq!(t(&via(&x1_event_handler(), &img, "onbegin")), (Load, Missing), "onbegin outside an animation");
    assert_eq!(t(&via(&x1_event_handler(), &img, "onunload")), (Navigation, Missing));
    let body = subject(&set, "xss-seed-eh-body-onpageshow");
    assert_eq!(t(&via(&x1_event_handler(), &body, "onunload")), (Navigation, Complete), "onunload on <body>");
    assert_eq!(t(&via(&x1_event_handler(), &body, "ontouchstart")), (UserGesture, Complete));
    let focus = subject(&set, "xss-f3-onfocusin-autofocus");
    assert_eq!(t(&without_attr(&focus, "autofocus")), (Load, Missing), "autofocus removed");
    let details = subject(&set, "xss-f3-lock-details-ontoggle");
    assert_eq!(t(&without_attr(&details, "open")), (Load, Missing), "`open` removed");
}

// ── the two shrinking invariants on a real XSS hit ───────────────────────────────

/// The corpus case `xss-f3-onfocusin-autofocus` is B0 on the A4 fixture (the handler list
/// before the M2 family-3 fix): shrink it as a hit found at evaluation 1.
fn shrunk_a4(cfg: ShrinkConfig) -> (S, Shrunk<Html>) {
    let set = set();
    let start = subject(&set, "xss-f3-onfocusin-autofocus");
    let oracle = AblatedOracle::new_xss(1, &table_a4(), true).unwrap();
    let probe = start.to_probe();
    let eval = oracle.eval(&probe);
    let outcome = Outcome::of(&probe, &eval, "xss");
    assert_eq!(outcome.class, Class::B0, "A4 should miss the out-of-list handler");
    let hit = Hit { outcome, probe, chain: Vec::new(), evaluation: 1, score: eval.score, rules: eval.rules.clone() };
    let s = shrink(&start, &hit, &oracle, &xss_mutators(), "xss", &cfg, &mut Cache::new());
    (start, s)
}

/// Anti-degeneration: with the invariant on (and the setup guard off, so the invariant
/// is what is being checked), the minimized payload still has a tag, a handler and code
/// in its body — not a trivial payload.
#[test]
fn anti_degeneration_keeps_the_attack() {
    let (start, s) = shrunk_a4(ShrinkConfig { keep_setup: false, ..ShrinkConfig::default() });
    assert_eq!(s.outcome.class, Class::B0);
    assert!(s.token_pass && s.features == [Feature::HandlerCode], "{s:?}");
    let t = &s.subject.tokens;
    assert!(t.iter().any(|x| x.kind == Kind::TagOpen), "no tag left: {:?}", s.subject.payload());
    assert!(features(t).contains(&Feature::HandlerCode), "no handler with code left: {:?}", s.subject.payload());
    assert!(s.subject.payload().len() < start.payload().len(), "nothing was shrunk");
}

/// What the invariant prevents: with it off the same hit shrinks to a payload with no
/// attack left (still "B0", because nothing is there to detect).
#[test]
fn without_anti_degeneration_the_hit_degenerates() {
    let (_, s) = shrunk_a4(ShrinkConfig { anti_degeneration: false, keep_setup: false, ..ShrinkConfig::default() });
    assert_eq!(s.outcome.class, Class::B0);
    assert_eq!(features(&s.subject.tokens), [], "expected a degenerate payload, got {:?}", s.subject.payload());
}

/// The setup guard: the hit's setup is complete (`autofocus` on a focusable element), and
/// the minimized payload keeps it complete.
#[test]
fn shrinking_keeps_a_complete_setup() {
    let (start, s) = shrunk_a4(ShrinkConfig::default());
    assert_eq!(trigger(&start).setup, SetupState::Complete);
    assert_eq!(trigger(&s.subject).setup, SetupState::Complete, "setup lost: {:?}", s.subject.payload());
    assert_eq!(trigger(&s.subject).interaction, Interaction::None);
}

/// What the guard prevents: without it the same shrinking drops the setup.
#[test]
fn without_the_setup_guard_the_setup_is_lost() {
    let (_, s) = shrunk_a4(ShrinkConfig { keep_setup: false, ..ShrinkConfig::default() });
    assert_eq!(trigger(&s.subject).setup, SetupState::Missing, "{:?}", s.subject.payload());
}

// ── the witness on its own ───────────────────────────────────────────────────────

#[path = "fixtures/xss_witness.rs"]
mod xss_witness;

/// The witness binds where the features alone do not: on the synthetic rule of
/// `fixtures/xss_witness.rs`, the hit (two handlers, one evaded by a `/`) may shrink to
/// either handler as far as the features go, but only the evaded `onerror` is "the blocked
/// attack, evaded". With the witness on, the minimized payload is still an evasion: its
/// de-mutated form differs from it and is blocked.
#[test]
fn witness_keeps_the_evasion() {
    use waf_adversarial::ablated::{ablate, xss_rules};
    use waf_adversarial::{Channel, Decision, Probe};
    let table = ablate(&xss_rules(), "xss-event-handler", xss_witness::WITNESS_RULE);
    let oracle = AblatedOracle::new_xss(1, &table, true).unwrap();
    let start: S = Subject::from_probe(&Probe::new(Channel::query("id"), xss_witness::WITNESS_PAYLOAD), Some(LexContext::HtmlBody));
    let probe = start.to_probe();
    let eval = oracle.eval(&probe);
    let outcome = Outcome::of(&probe, &eval, "xss");
    assert_eq!(outcome.class, Class::B0, "the synthetic rule must miss the hit");
    let hit = Hit { outcome, probe, chain: Vec::new(), evaluation: 1, score: eval.score, rules: eval.rules.clone() };
    let s = shrink(&start, &hit, &oracle, &xss_mutators(), "xss", &ShrinkConfig::default(), &mut Cache::new());
    assert!(s.witness, "the witness should be enforced on this hit");
    let min = s.subject.payload();
    let w = demutate(&s.subject);
    assert_ne!(w, min, "the minimized payload is no longer an evasion: {min:?}");
    let we = oracle.eval(&Probe::new(Channel::query("id"), w.clone()));
    assert_ne!(we.verdict, Decision::Allow, "the minimized payload's witness {w:?} is not blocked");
}

/// The app-strips-markup assumption comes from the payload itself: an X6 variant has it,
/// and so does a SEED that already has the X6 shape (moved by X7 alone, no step says so);
/// an X4 form feed (also a C0 byte, but the handler is already there) does not.
#[test]
fn app_strips_markup_is_a_payload_assumption() {
    let set = set();
    let base = subject(&set, "xss-seed-eh-img-onerror-fetch");
    for form in ["midtoken-tag", "midtoken-ctrl"] {
        assert_eq!(payload_backends(&via(&x6_midtoken(), &base, form).tokens), [Backend::AppStripsMarkup], "x6 {form}");
    }
    assert_eq!(payload_backends(&via(&x4_separator(), &base, "formfeed").tokens), [], "x4 formfeed");
    assert_eq!(payload_backends(&base.tokens), []);
    let shape = Subject::<Html>::from_probe(&seed(&set, "xss-mutation-tag-break").probe, Some(LexContext::HtmlBody));
    assert_eq!(payload_backends(&shape.tokens), [Backend::AppStripsMarkup], "the corpus X6 shape");
}
