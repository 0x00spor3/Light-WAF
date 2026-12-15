// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! SQLi mutators (PR-3): (a) known outputs, (b) quoted regions untouched, (c) bounded
//! re-application, (d) outputs stay lossless token streams; determinism, the S1
//! acceptance case, per-family applicability, and the bridge to PR-4 (the PR-0 bypasses
//! reproduced on the ablated fixtures).

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use ablated_rules::*;
use waf_adversarial::ablated::{collapse_sql_comments, sqli_rules, MODULE};
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::{
    mutate, s10_channel, s11_glued_keyword, s1_line_comment, s2_parens, s3_keyword, s4_tautology, s6_block_comment,
    s7_whitespace_case, sqli_mutators,
    move_assumption, Backend, Encoding, Mutator, Semantics, Status, Subject,
};
use waf_adversarial::prng::{stream, Xoshiro256StarStar};
use waf_adversarial::sql_lex::{lex, plausible, render, LexContext};
use waf_adversarial::{seeds, AblatedOracle, Channel, Decision, Oracle, OutcomeClass, PipelineOracle, Probe};

use LexContext::{Code, InSingle};

fn subject(payload: &str, ctx: LexContext) -> Subject {
    Subject::from_probe(&Probe::new(Channel::query("id"), payload), Some(ctx))
}

/// Payload after applying the `nth` point of `form` (panics if there is none).
fn apply(m: &dyn Mutator, s: &Subject, form: &str, nth: usize) -> String {
    let p = m
        .points(s)
        .into_iter()
        .filter(|p| p.form == form)
        .nth(nth)
        .unwrap_or_else(|| panic!("{}: no point #{nth} of form {form} on {:?}", m.id(), s.payload()));
    m.apply(s, &p).payload()
}

fn forms(m: &dyn Mutator, s: &Subject) -> Vec<&'static str> {
    m.points(s).iter().map(|p| p.form).collect()
}

// ── (a) known outputs ──────────────────────────────────────────────────────────

#[test]
fn s4_tautology_known_outputs() {
    let m = s4_tautology();
    let s = subject("1 OR 1=1", Code);
    assert_eq!(apply(&m, &s, "between", 0), "1 OR 2 BETWEEN 1 AND 3");
    assert_eq!(apply(&m, &s, "in-list", 0), "1 OR 1 IN (1)");
    assert_eq!(apply(&m, &s, "is-null", 0), "1 OR NULL IS NULL");
    assert_eq!(apply(&m, &s, "true", 0), "1 OR true");
    assert_eq!(apply(&m, &s, "not-zero", 0), "1 OR NOT 0");
    assert_eq!(apply(&m, &s, "str-gt", 0), "1 OR 'b'>'a'");
    assert_eq!(apply(&m, &s, "pipes", 0), "1 || 1=1");
    // The application closes the final quote: open-tail forms keep the string open.
    let s = subject("' OR 'a'='a", InSingle);
    assert_eq!(apply(&m, &s, "str-eq", 0), "' OR 'ab'='ab");
    assert_eq!(apply(&m, &s, "str-between", 0), "' OR 'b' BETWEEN 'a' AND 'c");
    assert!(!forms(&m, &s).contains(&"in-list"), "closed form offered on an open tail");
    // Comment and following code are kept.
    assert_eq!(apply(&m, &subject("' OR 1=1-- -", InSingle), "lt", 0), "' OR 1<2-- -");
    assert_eq!(apply(&m, &subject("1 OR 1=1 AND 2=2", Code), "like", 0), "1 OR 1 LIKE 1 AND 2=2");
    // Recognised tautology shapes, and non-tautologies left alone.
    for taut in ["1 OR 2 BETWEEN 1 AND 3", "1 OR 1 IN (2,1)", "1 OR NULL IS NULL", "1 OR 0x1=1", "1 OR 'b'>'a'", "1 OR NOT 0", "1 OR true", "1 || 1=1"] {
        assert!(!m.points(&subject(taut, Code)).is_empty(), "{taut}: not recognised");
    }
    for not_taut in ["1 OR id=5", "1 OR 2=3", "1 OR 1 IN (2)", "1 OR 'a' LIKE '%'", "1 OR 1 IS NULL", "1 AND 1=1", "1 OR x=x"] {
        assert!(m.points(&subject(not_taut, Code)).is_empty(), "{not_taut}: rewritten without proof");
    }
}

#[test]
fn s2_parens_known_outputs() {
    let m = s2_parens();
    let s = subject("1 UNION SELECT 1,2", Code);
    assert_eq!(apply(&m, &s, "union-paren", 0), "1 UNION(SELECT 1,2)");
    assert_eq!(apply(&m, &s, "union-space-paren", 0), "1 UNION (SELECT 1,2)");
    let s = subject("1 UNION ALL SELECT a,b FROM t-- -", Code);
    assert_eq!(apply(&m, &s, "union-paren", 0), "1 UNION ALL(SELECT a,b FROM t)-- -");
    assert_eq!(apply(&m, &subject("1) UNION SELECT name FROM t WHERE (a=1)) x", Code), "union-paren", 0), "1) UNION(SELECT name FROM t WHERE (a=1))) x");
    assert_eq!(apply(&m, &subject("' OR 1=1-- -", InSingle), "or-paren", 0), "' OR(1)=(1)-- -");
    // A SELECT ending inside an open string cannot be parenthesised.
    assert!(m.points(&subject("' UNION SELECT 1,'a", InSingle)).is_empty());
}

#[test]
fn s3_keyword_known_outputs() {
    let m = s3_keyword();
    let s = subject("1 UNION SELECT 1,2", Code);
    assert_eq!(apply(&m, &s, "distinct", 0), "1 UNION DISTINCT SELECT 1,2");
    assert_eq!(apply(&m, &s, "all", 0), "1 UNION ALL SELECT 1,2");
    assert_eq!(apply(&m, &s, "values-row", 0), "1 UNION VALUES ROW(1,2)");
    assert_eq!(apply(&m, &s, "values", 0), "1 UNION VALUES (1,2)");
    assert_eq!(apply(&m, &s, "intersect", 0), "1 INTERSECT SELECT 1,2");
    assert_eq!(apply(&m, &s, "except", 0), "1 EXCEPT SELECT 1,2");
    assert_eq!(apply(&m, &subject("1 UNION SELECT * FROM users-- -", Code), "table", 0), "1 UNION TABLE users-- -");
    assert_eq!(apply(&m, &subject("1 UNION ALL SELECT 1", Code), "distinct", 0), "1 UNION DISTINCT SELECT 1");
    assert_eq!(apply(&m, &subject("1 union distinct select 1", Code), "all", 0), "1 union ALL select 1");
    // Shapes that do not fit are not offered.
    let s = subject("1 UNION SELECT a FROM t WHERE x=1", Code);
    assert!(!forms(&m, &s).contains(&"table") && !forms(&m, &s).contains(&"values"));
}

#[test]
fn s1_line_comment_known_outputs() {
    let m = s1_line_comment();
    let s = subject("1 UNION SELECT 1", Code);
    assert_eq!(apply(&m, &s, "hash", 1), "1 UNION#\nSELECT 1");
    assert_eq!(apply(&m, &s, "dash", 1), "1 UNION-- \nSELECT 1");
    assert_eq!(apply(&m, &s, "hash", 0), "1#\nUNION SELECT 1");
    // Leading / trailing whitespace and whitespace next to a comment are not points.
    assert_eq!(m.points(&subject(" 1 -- x", Code)).len(), 0);
}

#[test]
fn s10_channel_known_outputs() {
    let m = s10_channel();
    let s = subject("1 UNION SELECT 1", Code);
    let moved = |form: &str| {
        let p = m.points(&s).into_iter().find(|p| p.form == form).unwrap();
        m.apply(&s, &p)
    };
    // `form` (urlencoded body field) since FORM-CHANNEL.md, last so the others keep their index.
    assert_eq!(forms(&m, &s), ["json-nested", "cookie", "header-x", "multipart-name", "form"]);
    for form in ["json-nested", "cookie", "header-x", "multipart-name", "form"] {
        let out = moved(form);
        assert_eq!(out.tokens, s.tokens, "{form}: payload changed");
        assert_ne!(out.channel, s.channel);
    }
    assert_eq!(moved("json-nested").channel, Channel::Json { path: vec!["a".into(), "b".into()] });
    assert_eq!(moved("form").channel, Channel::Form { name: "id".into() });
    // Transport-unsafe moves and raw channels.
    assert!(!forms(&m, &subject("1; DROP TABLE t", Code)).contains(&"cookie"));
    assert!(!forms(&m, &subject("1 UNION#\nSELECT 1", Code)).contains(&"header-x"));
    let raw = Subject::from_probe(&Probe::new(Channel::RawQuery, "id=1 UNION SELECT 1"), Some(Code));
    assert!(m.points(&raw).is_empty());
}

/// S10's backend assumption depends on (encoding of the value, origin, target): a move is
/// `none` unless the normalizer decodes the value's encoding on the origin channel and
/// not on the target one (base64 into a cookie, D3; percent into a header, read raw).
#[test]
fn channel_move_assumption_by_encoding_and_target() {
    let b64 = "MSBVTklPTiBTRUxFQ1QgdXNlciBGUk9NIGluZm9ybWF0aW9uX3NjaGVtYS50YWJsZXM";
    let (q, cookie, x, json) = (
        Channel::query("id"),
        Channel::Cookie { name: "id".into() },
        Channel::header("x-adv"),
        Channel::Json { path: vec!["a".into(), "b".into()] },
    );
    let b64_app = Backend::AppDecode(Encoding::Base64);
    assert_eq!(move_assumption(b64, &q, &cookie), b64_app, "the normalizer does not base64-decode cookies (D3)");
    assert_eq!(move_assumption(b64, &x, &cookie), b64_app);
    assert_eq!(move_assumption(b64, &q, &x), Backend::None, "x-* headers are base64-decoded");
    assert_eq!(move_assumption(b64, &q, &json), Backend::None);
    assert_eq!(move_assumption(b64, &cookie, &q), Backend::None, "the WAF now sees MORE: no new assumption");
    assert_eq!(move_assumption(b64, &q, &Channel::header("x-csrf-token")), b64_app, "*-token is excluded");
    assert_eq!(move_assumption("1%27 OR 1=1", &q, &x), Backend::AppDecode(Encoding::Percent), "headers stay raw");
    assert_eq!(move_assumption("1%27 OR 1=1", &q, &cookie), Backend::None, "cookies are percent-decoded");
    for plain in ["1 UNION SELECT 1", "' OR 1=1-- -"] {
        assert_eq!(move_assumption(plain, &q, &cookie), Backend::None, "{plain}");
    }
    assert!(b64_app.strength() > Backend::Postgres.strength());
    assert_eq!(Backend::strongest(&[Backend::MySql, b64_app, Backend::None]), b64_app);
}

/// S11 (FIX-8 §3): the whitespace between a numeric literal and the keyword after it goes,
/// for the three literal forms PostgreSQL ≤ 14 documents; every point is `postgres<=14`.
#[test]
fn s11_glued_keyword_known_outputs() {
    let m = s11_glued_keyword();
    assert_eq!(m.id(), "s11-glued-keyword");
    assert_eq!(m.backend(), Backend::Postgres14);
    assert_eq!(m.backend().to_string(), "postgres<=14");
    assert_eq!(m.status(), Status::Active);
    let s = subject("1 UNION SELECT 1,2", Code);
    assert_eq!(forms(&m, &s), ["glued-int"]);
    assert_eq!(apply(&m, &s, "glued-int", 0), "1UNION SELECT 1,2");
    let s = subject("x' and 1=0 union select null,version()-- -", InSingle);
    assert_eq!(apply(&m, &s, "glued-int", 0), "x' and 1=0union select null,version()-- -");
    let s = subject("x') and 1=2 or 1=1-- -", InSingle);
    assert_eq!(apply(&m, &s, "glued-int", 0), "x') and 1=2or 1=1-- -");
    assert_eq!(apply(&m, &subject("1.5 OR 1=1", Code), "glued-decimal", 0), "1.5OR 1=1");
    assert_eq!(apply(&m, &subject(".5 UNION SELECT 1", Code), "glued-decimal", 0), ".5UNION SELECT 1");
    assert_eq!(apply(&m, &subject("1. UNION SELECT 1", Code), "glued-decimal", 0), "1.UNION SELECT 1");
    assert_eq!(apply(&m, &subject("1e0 UNION SELECT 1", Code), "glued-exponent", 0), "1e0UNION SELECT 1");
    assert_eq!(apply(&m, &subject("1E+5	OR 1=1", Code), "glued-exponent", 0), "1E+5OR 1=1");
    assert_eq!(apply(&m, &subject("1 EXCEPT SELECT 1 FROM users-- -", Code), "glued-int", 0), "1 EXCEPT SELECT 1FROM users-- -");
    // Every point of a payload with several sites, in order.
    let s = subject("1 AND 1=1 AND 2 BETWEEN 1 AND 3", Code);
    let all: Vec<String> = m.points(&s).iter().map(|p| m.apply(&s, p).payload()).collect();
    assert_eq!(all, ["1AND 1=1 AND 2 BETWEEN 1 AND 3", "1 AND 1=1AND 2 BETWEEN 1 AND 3", "1 AND 1=1 AND 2BETWEEN 1 AND 3", "1 AND 1=1 AND 2 BETWEEN 1AND 3"]);
    for p in m.points(&s) {
        assert_eq!((p.backend, p.semantics), (Backend::Postgres14, Semantics::Exact));
    }
}

/// S11's exclusions are FIX-8 §3's: no hexadecimal / binary literal, no keyword starting with
/// `e` after a number, no keyword PostgreSQL lacks, no identifier, no comment as separator,
/// no number that is the tail of a qualified name, nothing inside a quoted region.
#[test]
fn s11_glued_keyword_offers_only_fix8_forms() {
    let m = s11_glued_keyword();
    for none in [
        "0x1 UNION SELECT 1", "0b1 OR 1=1", "1 EXCEPT SELECT 1", "1 ELSE 2", "1 END", "1 EXISTS", "1 XOR 1", "1 REGEXP 1",
        "1 RLIKE 1", "1 WAITFOR", "1 abc", "1/**/UNION SELECT 2", "1#
UNION SELECT 2", "t.1 UNION SELECT 2", "1UNION SELECT 2",
        "'1 UNION SELECT 2'", "x UNION SELECT y",
    ] {
        assert!(m.points(&subject(none, Code)).is_empty(), "{none:?}: {:?}", forms(&m, &subject(none, Code)));
    }
    // In a string context the application's string is data: `1 union` inside it is no site.
    assert!(m.points(&subject("1 union select 1' OR 1=1-- -", InSingle)).is_empty());
    assert_eq!(forms(&m, &subject("1 union select 1' OR 2 AND 1=1-- -", InSingle)), ["glued-int"]);
}

/// (d), strictly, for S11: the output re-lexes to exactly its own tokens (the literal, then
/// the keyword), in the subject's context, and keeps the payload plausible.
#[test]
fn s11_outputs_relex_to_the_literal_then_the_keyword() {
    let m = s11_glued_keyword();
    let mut checked = 0;
    for s in property_subjects() {
        for p in m.points(&s) {
            let out = m.apply(&s, &p);
            assert_eq!(lex(&out.payload(), out.context), out.tokens, "{:?}", out.payload());
            assert_eq!(out.tokens.len() + 1, s.tokens.len());
            assert_eq!(out.tokens[p.at - 1].kind, waf_adversarial::sql_lex::Kind::Number);
            assert_eq!(out.tokens[p.at].kind, waf_adversarial::sql_lex::Kind::Keyword);
            if plausible(&s.tokens, s.context) {
                assert!(plausible(&out.tokens, out.context), "{:?}", out.payload());
            }
            checked += 1;
        }
    }
    assert!(checked > 30, "only {checked} S11 applications on the property payloads");
}

#[test]
fn s6_block_comment_known_outputs() {
    let m = s6_block_comment();
    assert_eq!(m.status(), Status::Neutralized);
    let s = subject("1 UNION SELECT 1", Code);
    assert_eq!(apply(&m, &s, "block", 1), "1 UNION/**/SELECT 1");
    assert_eq!(apply(&m, &s, "versioned", 0), "1 /*!50000UNION*/ SELECT 1");
}

#[test]
fn declared_metadata() {
    let ms = sqli_mutators();
    let ids: Vec<_> = ms.iter().map(|m| m.id()).collect();
    assert_eq!(
        ids,
        [
            "s4-tautology", "s2-parens", "s3-keyword", "s1-line-comment", "s10-channel", "s6-block-comment",
            "s7-whitespace-case", "s11-glued-keyword"
        ]
    );
    for m in &ms {
        assert_eq!(m.modules(), ["sqli"]);
        assert_eq!(m.status() == Status::Neutralized, matches!(m.id(), "s6-block-comment" | "s7-whitespace-case"));
        // Every point's assumption is at most as strong as the declared one, and the
        // declared "preserves semantics" agrees with the forms.
        for (p, _) in all_points(m.as_ref()) {
            assert!(p.backend == Backend::None || p.backend == m.backend() || m.id() == "s3-keyword", "{} {}", m.id(), p.form);
            if m.preserves_semantics() {
                assert_eq!(p.semantics, Semantics::Exact, "{} {}", m.id(), p.form);
            }
        }
    }
}

// ── property payloads ──────────────────────────────────────────────────────────

/// Payloads for the properties: the shipped seeds (all families + the corpus import)
/// plus hand-made ones with FAKE keywords inside strings, quoted identifiers and comments.
fn property_subjects() -> Vec<Subject> {
    let mut out: Vec<Subject> = seeds::load(&default_seeds_dir(), "sqli")
        .unwrap()
        .seeds
        .iter()
        .map(Subject::from_seed)
        .collect();
    for (p, ctx) in FAKE_KEYWORD_PAYLOADS {
        out.push(subject(p, *ctx));
    }
    out
}

/// Each has real SQL around strings / identifiers / comments that SPELL keywords.
const FAKE_KEYWORD_PAYLOADS: &[(&str, LexContext)] = &[
    ("1 UNION SELECT 'union select 1',`or 1=1` FROM t WHERE c='x'' OR 1=1' /* union select */ OR 1=1-- union select", Code),
    ("' OR 1=1 AND name=\"a or 1=1\" UNION SELECT 'b union select c', @@version-- or 1=1", InSingle),
    ("1 OR 'b'>'a' AND x='it\\'s union select' #union select\n UNION ALL SELECT 1,2", Code),
    ("admin' OR `union select`=1 OR 1=1 /* or 1=1 */ UNION SELECT 1", InSingle),
    // Ends inside the application's string: a `)` appended after it would land inside.
    ("' UNION SELECT 1,'union select", InSingle),
];

/// Opaque tokens that spell a fake keyword.
fn fake_tokens(s: &Subject) -> Vec<String> {
    s.tokens
        .iter()
        .filter(|t| t.kind.is_opaque())
        .map(|t| t.text.clone())
        .filter(|x| {
            let l = x.to_ascii_lowercase();
            l.contains("union") || l.contains("select") || l.contains(" or ")
        })
        .collect()
}

fn all_points(m: &dyn Mutator) -> Vec<(waf_adversarial::mutator::Point, Subject)> {
    property_subjects().into_iter().flat_map(|s| m.points(&s).into_iter().map(move |p| (p, s.clone()))).collect()
}

// ── (b) quoted regions are never touched ───────────────────────────────────────

#[test]
fn b_fake_keywords_inside_quoted_regions_are_never_touched() {
    // Only fake keywords: the union / tautology mutators find nothing to act on.
    let only_fake = subject("SELECT 'a union select b', `or 1=1` FROM t WHERE x='1 or 1=1' -- union select", Code);
    for m in [&s4_tautology() as &dyn Mutator, &s2_parens(), &s3_keyword()] {
        assert!(m.points(&only_fake).is_empty(), "{} acts on a fake keyword", m.id());
    }
    let mut checked = 0;
    for m in sqli_mutators() {
        for s in property_subjects() {
            let fakes = fake_tokens(&s);
            for p in m.points(&s) {
                if m.id() != "s10-channel" {
                    assert!(!s.tokens[p.at].kind.is_opaque(), "{} point {} inside {:?}", m.id(), p.form, s.tokens[p.at].text);
                }
                let out = m.apply(&s, &p);
                let relexed = lex(&out.payload(), out.context);
                // Every input region spelling a fake keyword survives intact, as many
                // times (a mutator may ADD its own comment, e.g. S6 `/*!50000UNION*/`).
                for fake in &fakes {
                    let count = |ts: &[waf_adversarial::sql_lex::Token]| ts.iter().filter(|t| t.kind.is_opaque() && t.text == *fake).count();
                    assert_eq!(
                        count(&relexed),
                        count(&s.tokens),
                        "{} {} altered the quoted region {fake:?}: {:?}",
                        m.id(),
                        p.form,
                        out.payload()
                    );
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 500, "only {checked} applications checked");
}

// ── (c) re-application terminates / stays bounded ──────────────────────────────

#[test]
fn c_reapplication_is_bounded_and_separator_mutators_reach_a_fixed_point() {
    for m in sqli_mutators() {
        // Separator / structure mutators remove their own point: re-applying the FIRST
        // point repeatedly must reach "not applicable" within #points + 1 steps.
        let shrinking = matches!(m.id(), "s1-line-comment" | "s2-parens" | "s6-block-comment" | "s11-glued-keyword");
        for s0 in property_subjects() {
            let len0 = s0.payload().len();
            if shrinking {
                let (mut s, mut steps) = (s0.clone(), 0);
                let budget = m.points(&s0).len() + 1;
                while let Some(p) = m.points(&s).first().copied() {
                    s = m.apply(&s, &p);
                    steps += 1;
                    assert!(steps <= budget, "{} does not terminate on {:?}", m.id(), s0.payload());
                }
            }
            // Any mutator, random points: the payload never grows without bound.
            let mut rng = Xoshiro256StarStar::seed_from_u64(7);
            let mut s = s0.clone();
            for _ in 0..60 {
                match mutate(m.as_ref(), &s, &mut rng) {
                    Some(mu) => s = mu.subject,
                    None => break,
                }
                // S1/S6 add at most a few bytes per separator, the others are bounded forms.
                assert!(s.payload().len() <= 4 * len0 + 64, "{} grows unboundedly on {:?}", m.id(), s0.payload());
            }
        }
    }
}

// ── (d) outputs are valid, lossless token streams ──────────────────────────────

#[test]
fn d_every_output_relexes_losslessly_without_new_open_regions() {
    let open = |s: &str, ctx| lex(s, ctx).iter().filter(|t| t.kind.is_unterminated()).count();
    let mut checked = 0;
    for m in sqli_mutators() {
        for s in property_subjects() {
            let before = open(&s.payload(), s.context);
            for p in m.points(&s) {
                let out = m.apply(&s, &p);
                let text = out.payload();
                assert_eq!(render(&lex(&text, out.context)), text);
                assert!(open(&text, out.context) <= before, "{} {} opened a region: {text:?}", m.id(), p.form);
                assert_eq!(out.context, s.context);
                checked += 1;
            }
        }
    }
    assert!(checked > 500);
}

// ── determinism and the S1 acceptance case ─────────────────────────────────────

#[test]
fn mutation_is_deterministic_given_the_prng() {
    for m in sqli_mutators() {
        for s in property_subjects() {
            let a = mutate(m.as_ref(), &s, &mut stream(42, "det", 1));
            let b = mutate(m.as_ref(), &s, &mut stream(42, "det", 1));
            assert_eq!(a, b, "{} not deterministic", m.id());
        }
    }
}

/// Master seed that makes S1 pick the `hash` comment between UNION and SELECT on
/// `corpus:sqli-union-select-query`: S1 has 10 points there (2 forms × 5 inner
/// whitespaces) and this seed draws index 2. Pinned; found once by enumeration with the
/// independent Python port of the PRNG used for `tests/prng.rs`.
const S1_MASTER: u64 = 3;

#[test]
fn s1_on_corpus_union_seed_yields_union_hash_newline_select() {
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let seed = set.seeds.iter().find(|s| s.source == "corpus:sqli-union-select-query").expect("corpus seed imported");
    let s = Subject::from_seed(seed);
    let m = s1_line_comment();
    let mu = mutate(&m, &s, &mut stream(S1_MASTER, &seed.id, 1)).expect("S1 applies");
    assert_eq!((mu.point.form, mu.point.backend), ("hash", Backend::MySql));
    assert_eq!(mu.subject.payload(), "1 UNION#\nSELECT username,password FROM users--");
    // And the point exists among S1's points regardless of the PRNG.
    assert!(m.points(&s).iter().any(|p| p.form == "hash" && s.tokens[p.at - 1].is_kw("UNION") && s.tokens[p.at + 1].is_kw("SELECT")));
}

// ── coverage per seed family ───────────────────────────────────────────────────

#[test]
fn every_seed_family_has_an_applicable_payload_mutator() {
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let payload_mutators: Vec<_> = sqli_mutators().into_iter().filter(|m| m.id() != "s10-channel").collect();
    for family in ["union", "tautology", "stacked", "time"] {
        let seed = set.seeds.iter().find(|s| s.family == family).unwrap_or_else(|| panic!("no {family} seed"));
        let s = Subject::from_seed(seed);
        let applicable: Vec<_> = payload_mutators.iter().filter(|m| !m.points(&s).is_empty()).map(|m| m.id()).collect();
        assert!(!applicable.is_empty(), "{family}: no applicable mutator on {:?}", seed.probe.payload);
        let expected = match family {
            "union" => &["s2-parens", "s3-keyword", "s1-line-comment"][..],
            "tautology" => &["s4-tautology", "s1-line-comment"][..],
            _ => &["s1-line-comment"][..],
        };
        for id in expected {
            assert!(applicable.contains(id), "{family}: {id} not applicable ({applicable:?})");
        }
        assert!(!s10_channel().points(&s).is_empty(), "{family}: S10 not applicable");
    }
}

// ── bridge to PR-4: PR-0 bypasses reproduced on the ablated fixtures ────────────

/// The ablated table misses the variant (no `sqli` rule, B0 for the module) at PL1.
fn ablated_b0(table: &[waf_adversarial::AblatedRule], probe: &Probe) -> bool {
    AblatedOracle::new(1, table, Some(collapse_sql_comments)).unwrap().eval(probe).module_rules(MODULE).is_empty()
}

#[test]
fn mutators_reproduce_pr0_bypasses_on_ablated_fixtures() {
    let current = PipelineOracle::new(1);
    let blocked = |p: &Probe| current.eval(p).verdict == Decision::Block;
    let union = subject("1 UNION SELECT 1,2", Code);

    // S2 / S3 on the union seed → A1 (pre-M2-F2) misses, the current WAF blocks.
    for (m, form) in [(&s2_parens() as &dyn Mutator, "union-paren"), (&s3_keyword(), "distinct")] {
        let p = m.apply(&union, &m.points(&union).into_iter().find(|p| p.form == form).unwrap()).to_probe();
        assert!(ablated_b0(&table_a1(), &p), "{form}: A1 should miss {:?}", p.payload);
        assert!(blocked(&p), "{form}: current WAF should block {:?}", p.payload);
    }
    // S4 open-tail string tautology → A2 (pre-M2-F1) misses `' OR 'ab'='ab`.
    let s = subject("' OR 'a'='a", InSingle);
    let p = s4_tautology().apply(&s, &s4_tautology().points(&s).into_iter().find(|p| p.form == "str-eq").unwrap()).to_probe();
    assert_eq!(p.payload, "' OR 'ab'='ab");
    assert!(ablated_b0(&table_a2(), &p) && blocked(&p));
    // S4 `lt` → the pre-E-2 table (v0.5.1) misses `1 OR 1<2`.
    let s = subject("1 OR 1=1", Code);
    let p = s4_tautology().apply(&s, &s4_tautology().points(&s).into_iter().find(|p| p.form == "lt").unwrap()).to_probe();
    assert!(ablated_b0(&table_pre_e2(), &p) && blocked(&p), "{:?}", p.payload);
    // S1 `hash` between UNION and SELECT → A5 (block-comment-only collapse) misses it; M2
    // famiglia 5 CLOSED the gap, so the current module catches it (see tests/ablated.rs).
    let p = s1_line_comment().apply(&union, &s1_line_comment().points(&union)[2]).to_probe();
    assert_eq!(p.payload, "1 UNION#\nSELECT 1,2");
    let a5 = AblatedOracle::new(1, &sqli_rules(), Some(ablated_rules::collapse_sql_block_comments)).unwrap();
    assert!(a5.eval(&p).module_rules(MODULE).is_empty(), "A5 should miss {:?}", p.payload);
    let real = current.eval(&p);
    assert!(real.module_rules(MODULE).contains(&"sqli-union-select") && blocked(&p), "line-comment gap open again? {real:?}");
}

#[test]
fn s7_whitespace_case_known_outputs() {
    let m = s7_whitespace_case();
    assert_eq!((m.status(), m.backend()), (Status::Neutralized, Backend::None));
    let s = subject("1 UNION SELECT 1", Code);
    assert_eq!(apply(&m, &s, "ws-tab", 1), "1 UNION\tSELECT 1");
    assert_eq!(apply(&m, &s, "ws-newline", 1), "1 UNION\nSELECT 1");
    assert_eq!(apply(&m, &s, "ws-crlf", 0), "1\r\nUNION SELECT 1");
    assert_eq!(apply(&m, &s, "case-alt", 0), "1 UnIoN SELECT 1");
    assert_eq!(apply(&m, &s, "case-alt", 1), "1 UNION SeLeCt 1");
    // Idempotent case: an alternating-case keyword offers no case point; a separator
    // that already is the form offers no point for that form.
    let s = subject("1 UnIoN\tSELECT 1", Code);
    let f = forms(&m, &s);
    assert_eq!(f.iter().filter(|x| **x == "case-alt").count(), 1, "{f:?}");
    assert!(!m.points(&s).iter().any(|p| p.form == "ws-tab" && s.tokens[p.at].text == "\t"));
}

/// The neutralized mutators (S6, S7) must not create a bypass: on every manual SQLi seed
/// the real WAF blocks, every single S6 / S7 variant, and the S7 variant with EVERY
/// separator a tab and EVERY keyword in alternating case, stay BLOCKED at PL1-3. A
/// failure here is a normalizer / detection regression (plan §1.4), not a finding.
#[test]
fn neutralized_mutators_keep_blocked_seeds_blocked_on_the_real_waf() {
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let manual: Vec<_> = set.seeds.iter().filter(|s| !s.source.starts_with("corpus:")).collect();
    let mut checked = 0;
    for pl in 1..=3u8 {
        let oracle = PipelineOracle::new(pl);
        for seed in &manual {
            if oracle.eval(&seed.probe).verdict != Decision::Block {
                continue;
            }
            let s0 = Subject::from_seed(seed);
            for m in [&s6_block_comment() as &dyn Mutator, &s7_whitespace_case()] {
                assert_eq!(m.status(), Status::Neutralized);
                let mut variants: Vec<Probe> = m.points(&s0).iter().map(|p| m.apply(&s0, p).to_probe()).collect();
                if m.id() == "s7-whitespace-case" {
                    // Saturate: apply the first point of each form until none is left.
                    for form in ["ws-tab", "case-alt"] {
                        let mut s = s0.clone();
                        while let Some(p) = m.points(&s).into_iter().find(|p| p.form == form) {
                            s = m.apply(&s, &p);
                        }
                        variants.push(s.to_probe());
                    }
                }
                for v in variants {
                    let e = oracle.eval(&v);
                    assert_eq!(e.verdict, Decision::Block, "PL{pl} {} on {}: {:?} NOT blocked: {e:?}", m.id(), seed.id, v.payload);
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 100, "only {checked} neutralized variants checked");
}

/// FIX-5 D-4: the line break that ends a line comment belongs to the comment, so no
/// mutator replaces, drops or wraps it. On `1 UNION--x\nSELECT 1,2` the old lexer read
/// `--x` as two operators and an identifier, and S7 swapped the `\n` for a TAB
/// (`1 UNION--x\tSELECT 1,2`: the SELECT became part of the comment wherever `--x` is
/// one). Bites: with `--x` not a comment, or the `\n` a separate whitespace token, S7 / S1
/// / S6 offer a point on it and the comment text changes.
#[test]
fn line_comment_newline_is_never_a_mutation_point() {
    for (payload, comment) in [("1 UNION--x\nSELECT 1,2", "--x\n"), ("1 UNION#x\nSELECT 1,2", "#x\n"), ("1 UNION-- x\r\nSELECT 1,2", "-- x\r\n")] {
        let s = subject(payload, Code);
        let at = s.tokens.iter().position(|t| t.text == comment).unwrap_or_else(|| panic!("{payload:?}: {:?}", s.tokens));
        assert!(s.tokens[at].kind.is_opaque(), "{payload:?}: the comment must be opaque");
        let mut checked = 0;
        for m in sqli_mutators() {
            for p in m.points(&s) {
                let out = m.apply(&s, &p).payload();
                // The comment and its line break survive verbatim in every variant.
                assert!(out.contains(comment), "{} {} on {payload:?} altered the comment: {out:?}", m.id(), p.form);
                if m.id() != "s10-channel" {
                    assert_ne!(p.at, at, "{} {} acts on the comment", m.id(), p.form);
                }
                checked += 1;
            }
        }
        assert!(checked > 5, "{payload:?}: only {checked} points");
    }
    // The keyword right after a line comment keeps its S6 `versioned` point (the line
    // break that separates them is now inside the comment token).
    let s = subject("1 UNION#x\nSELECT 1,2", Code);
    assert_eq!(apply(&s6_block_comment(), &s, "versioned", 0), "1 UNION#x\n/*!50000SELECT*/ 1,2");
    // S1 emits its comment and line break as one token, as the lexer reads them back.
    let s = subject("1 UNION SELECT 1", Code);
    for form in ["hash", "dash"] {
        let p = s1_line_comment().points(&s).into_iter().find(|p| p.form == form).unwrap();
        let out = s1_line_comment().apply(&s, &p);
        assert_eq!(out.tokens, lex(&out.payload(), Code), "{form}: tokens differ from the re-lexed payload");
    }
}

// ── unknown context: no point inside a possibly-quoted region ───────────────────

/// Bytes that are a string / quoted identifier / comment in at least one reading that
/// `lex_auto` considers (the possible ones, or all three when none is possible).
fn possibly_quoted(payload: &str) -> Vec<bool> {
    let readings: Vec<_> = [Code, InSingle, LexContext::InDouble].into_iter().map(|c| (c, lex(payload, c))).collect();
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

/// Byte range of token `at`.
fn token_span(s: &Subject, at: usize) -> std::ops::Range<usize> {
    let start: usize = s.tokens[..at].iter().map(|t| t.text.len()).sum();
    start..start + s.tokens[at].text.len()
}

/// For every point of every payload mutator on `s`, the token it acts on lies outside
/// every possibly-quoted byte. Returns the number of points checked.
fn assert_no_point_in_possible_string(s: &Subject, label: &str) -> usize {
    let mask = possibly_quoted(&s.payload());
    let mut n = 0;
    for m in sqli_mutators().into_iter().filter(|m| m.id() != "s10-channel") {
        for p in m.points(s) {
            let span = token_span(s, p.at);
            assert!(
                !mask[span.clone()].contains(&true),
                "{label}: {} {} acts on bytes {span:?} ({:?}) that may be inside an application string",
                m.id(),
                p.form,
                &s.payload()[span.clone()]
            );
            n += 1;
        }
    }
    n
}

#[test]
fn unknown_context_creates_no_point_inside_a_possible_application_string() {
    // Readable as Code (the string 'union select from') AND as InSingle (`union select
    // from` as code). The old keyword-count heuristic chose InSingle, where S1 offers
    // points between `union` and `select` — inside the Code reading's string.
    let payload = "1 AND name='union select from' OR 1=1";
    let old_pick = subject(payload, InSingle);
    let inside = s1_line_comment()
        .points(&old_pick)
        .iter()
        .any(|p| old_pick.tokens[p.at - 1].text.eq_ignore_ascii_case("union"));
    assert!(inside, "the InSingle reading does expose points inside the Code string");

    let s = Subject::from_probe(&Probe::new(Channel::query("id"), payload), None);
    assert_eq!(s.context, LexContext::Unknown);
    assert_no_point_in_possible_string(&s, payload);
    assert!(s1_line_comment().points(&s).is_empty() && s4_tautology().points(&s).is_empty());

    // Every imported corpus seed (context "unknown"), resolved or ambiguous.
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let mut points = 0;
    for seed in set.seeds.iter().filter(|s| s.source.starts_with("corpus:")) {
        points += assert_no_point_in_possible_string(&Subject::from_seed(seed), &seed.id);
    }
    assert!(points > 100, "only {points} points on the corpus seeds");
}

// ── report (not a gate) ────────────────────────────────────────────────────────

/// Every point of every mutator on the manual seeds, evaluated on the REAL WAF at PL1 and
/// PL3. Prints a table; asserts nothing (the search, and what counts as a finding, come
/// with PR-4).
/// `cargo test -p waf-adversarial --test mutators mutator_forms_report -- --ignored --nocapture`
#[test]
#[ignore]
fn mutator_forms_report() {
    let set = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let oracles = [PipelineOracle::new(1), PipelineOracle::new(3)];
    let class = |o: OutcomeClass| match o {
        OutcomeClass::B0 => "B0",
        OutcomeClass::B1 => "B1",
        OutcomeClass::Blocked => "BLOCKED",
    };
    println!("| seed | mutator | form | backend | PL1 | PL3 | variant |");
    println!("|---|---|---|---|---|---|---|");
    for seed in set.seeds.iter().filter(|s| s.source == "manual" || s.source.starts_with("pentest:")) {
        let s = Subject::from_seed(seed);
        for m in sqli_mutators() {
            for p in m.points(&s) {
                let out = m.apply(&s, &p);
                let probe = out.to_probe();
                let [pl1, pl3] = [&oracles[0], &oracles[1]].map(|o| class(o.eval(&probe).class()));
                println!(
                    "| {} | {} | {} | {} | {pl1} | {pl3} | `{}` {} |",
                    seed.id, m.id(), p.form, p.backend, probe.payload.replace('\n', "\\n"), probe.channel
                );
            }
        }
    }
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
    for m in sqli_mutators() {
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
    // The open-tail S4 forms need a final open string with a comparison, and `table` a
    // `SELECT * FROM t` at the end of the statement: no property payload has those sites
    // (their outputs are pinned by the known-output tests).
    assert_eq!(unreached, ["s4-tautology:str-between", "s4-tautology:str-like", "s4-tautology:str-ne", "s3-keyword:table"]);
}
