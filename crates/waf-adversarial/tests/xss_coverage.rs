// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Coverage of the imported corpus XSS seeds (PR-6b §1): how many keep a payload mutation
//! point once prepared for the search (`prepare::<Html>`: value extraction for the raw
//! channels, the module's reviewed `[[corpus_context]]` entries, then the grammar), by
//! the groups of PR-6a.md §8b.

use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::{xss_mutators, Html};
use waf_adversarial::prepare::{prepare, ContextSource, Prepared};
use waf_adversarial::seeds;

/// PR-6a.md §8b: the 43 imported seeds that had zero payload points, by group; plus the
/// zero-point seeds of M2 XSS-APPTAG (in D, and group F).
const GROUPS: &[(&str, &[&str])] = &[
    (
        "A",
        &[
            "xss-f3-double-quoted-value",
            "xss-f3-single-quoted-value",
            "xss-f3-after-quoted-no-space",
            "xss-f4-href-backtick-call",
            "xss-f4-href-unquoted-assign",
            "xss-f4-href-single-quoted-assign",
            "xss-f4-iframe-src-import",
            "xss-f4-form-action-throw",
            "xss-f4-entity-tab-inside-scheme",
            "xss-f4-accepted-fp-noop-semicolon",
            "xss-f4-accepted-fp-noop-void-space",
            "xss-f4-accepted-fp-noop-empty",
            "xss-f4-accepted-fp-noop-void-call",
        ],
    ),
    (
        "B",
        &[
            "xss-javascript-proto-query",
            "xss-vbscript-proto-query",
            "xss-f4-param-fetch-backtick",
            "xss-f4-param-location-name",
            "xss-f4-param-paren-first",
            "xss-f4-json-leaf-start",
            "xss-js-sink-invocation-query",
        ],
    ),
    ("C", &["xss-f3-newline-separator", "xss-f3-tab-separator"]),
    (
        "D",
        &[
            "xss-script-tag-query",
            "xss-mutation-tag-break",
            "xss-eval-cookie",
            "xss-document-cookie-bracket-query",
            "xss-graphql-raw-body-encoded",
            "xss-wire-json-unicode-svg-onload",
            "xss-f4-param-space-after-colon",
            "xss-f4-param-bracket-access",
            "xss-f4-tab-inside-scheme",
            "xss-f4-lf-inside-scheme",
            "xss-f4-leading-space-control",
            "xss-f4-line-comment-newline",
            "mp-xss-lf",
            // M2 XSS-APPTAG: a breakout with no separator or a `/` one, the `javascript:`
            // URLs with a parenthesised callee, and the accepted false positives.
            "xss-apptag-no-separator",
            "xss-apptag-slash-separator",
            "xss-apptag-accepted-fp-code-string",
            "xss-apptag-accepted-fp-two-groups",
            "xss-apptag-jsurl-space-paren",
            "xss-apptag-jsurl-comma-callee",
            "xss-apptag-jsurl-template",
            "xss-apptag-jsurl-space-between-groups",
            "xss-apptag-jsurl-iife-function",
            "xss-apptag-jsurl-feff",
            "xss-apptag-jsurl-leading-space",
            "xss-apptag-jsurl-header",
            "xss-apptag-jsurl-json",
            "xss-apptag-jsurl-multipart-name",
            // FIX-CANON R1: a malformed multipart body the parser cannot follow (fallback only).
            "mp-canon-r1-attacker-marker-fallback",
        ],
    ),
    (
        "E",
        &[
            "xss-document-cookie-query",
            "xss-data-html-uri-query",
            "xss-innerhtml-query",
            "xss-js-sink-call-query",
            "xss-script-tag-b64",
            "xss-entity-lpar-handler",
            "xss-mutation-nul-split-b64-path",
            "xss-mutation-tag-break-b64-path",
        ],
    ),
    (
        "F",
        &[
            // M2 XSS-APPTAG: no single mutable value (a raw query with `%FF`), or a channel
            // that cannot carry the payload (a quote in a multipart field name).
            "xss-apptag-fffd-filler-quote-pct-ff",
            "xss-apptag-fffd-filler-tag-pct-ff",
            "xss-apptag-multipart-name-onpageshow",
            // FIX-CANON R1: the §13 regressions, raw queries with `%FF`.
            "xss-canon-r1-proto-paren-string-ff",
            "xss-canon-r1-proto-paren-group-ff",
            "xss-canon-r1-attr-body-word-ff",
            "xss-canon-r1-attr-body-first-ff",
        ],
    ),
];

fn group_of(id: &str) -> &'static str {
    GROUPS.iter().find(|(_, ids)| ids.contains(&id)).map_or("-", |(g, _)| g)
}

/// Every imported corpus XSS seed, prepared as the search prepares it.
fn prepared_corpus() -> Vec<(String, Prepared<Html>)> {
    let set = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let ms = xss_mutators();
    set.seeds.iter().filter(|s| s.source.starts_with("corpus:")).map(|s| (s.id.clone(), prepare(s, &set, &ms))).collect()
}

fn source(c: ContextSource) -> &'static str {
    match c {
        ContextSource::Seed => "seed",
        ContextSource::Override => "override",
        ContextSource::Grammar => "grammar",
        ContextSource::None => "-",
    }
}

/// Prints the coverage table (asserts nothing).
/// `cargo test -p waf-adversarial --test xss_coverage coverage_report -- --ignored --nocapture`
#[test]
#[ignore]
fn coverage_report() {
    let all = prepared_corpus();
    println!("| seed | group | channel | context | from | payload pts | X7 pts | zero reason |");
    println!("|---|---|---|---|---|---|---|---|");
    for (id, p) in &all {
        println!(
            "| {id} | {} | {} | {} | {} | {} | {} | {} |",
            group_of(id),
            p.subject.channel,
            p.subject.context,
            source(p.context_source),
            p.points,
            p.channel_points,
            p.zero.as_ref().map_or("-".to_string(), |z| z.describe("value"))
        );
    }
    println!("\n| group | seeds | with payload points | zero |\n|---|---|---|---|");
    for (g, ids) in GROUPS {
        let with = ids.iter().filter(|id| all.iter().any(|(i, p)| i == *id && p.points > 0)).count();
        println!("| {g} | {} | {with} | {} |", ids.len(), ids.len() - with);
    }
    let zero = all.iter().filter(|(_, p)| p.points == 0).count();
    println!("\n{zero} of {} imported corpus XSS seeds have zero payload points", all.len());
}

/// The 13 seeds of PR-6a's group A (ambiguous then between `html-body` and a quoted
/// attribute breakout) are resolved to `html-body` by the GRAMMAR alone since PR-6b: each
/// quoted-attribute reading needs a tokenizer parse error to leave the application's
/// value (`html_lex::breakout_parse_error`), so `html-body` is the only reading left. No
/// `[[corpus_context]]` entry is involved, and each keeps payload mutation points.
#[test]
fn group_a_resolves_to_html_body_by_the_parse_error_rule() {
    let all = prepared_corpus();
    let (_, group_a) = GROUPS.iter().find(|(g, _)| *g == "A").unwrap();
    assert_eq!(group_a.len(), 13);
    for id in *group_a {
        let (_, p) = all.iter().find(|(i, _)| i == id).unwrap_or_else(|| panic!("{id}: not imported"));
        assert_eq!(p.subject.context.to_string(), "html-body", "{id}: context");
        assert_eq!(source(p.context_source), "grammar", "{id}: context source");
        assert!(p.points > 0, "{id}: no payload mutation point");
    }
}

/// The imported corpus XSS seeds that keep ZERO payload mutation points, pinned by group
/// (PR-6b §1), so a change of the lexer, of the plausibility rules or of the forms shows up
/// here. 20 of 62 since PR-6b (43 in PR-6a.md §8b), 21 of 76 with M2 family 3b, 20 of 76
/// since the multipart import fix (FORM-CHANNEL.md):
/// - B: a JavaScript expression that is not a URL (`url` excluded by design);
/// - D: the spurious single readings now `Unknown` (attribute breakout needing a tokenizer
///   error), the `url` / `attr-unq` ambiguous URLs, a body that is not extractable, script
///   text opaque to every form, the X6 shape itself, and a multipart value no form applies to;
/// - E: bare JavaScript, base64 values (S8, PR-8), a `data:` URL, a header built on
///   structural entities;
/// - F (M2 XSS-APPTAG): a raw query with no single decodable value, a multipart field name
///   that cannot carry a quote.
///
/// M2 XSS-APPTAG adds 17 (37 of 116): in D the breakouts with no separator or a `/` one,
/// the `javascript:` URLs with a parenthesised callee and the two accepted false positives
/// (context not determinable: ambiguous regions stay opaque); in F the rest. The X7
/// channel still mutates every one of them but the three of F.
///
/// FIX-CANON R1 adds 5 (42 of 129): in F the four `%FF` raw queries of the §13 regressions, in D
/// the malformed multipart body with a client-written U+FFFE (fallback text only).
///
/// `xss-f3b-multipart-name-fill-onpageshow` (M2 family 3b) was pinned here, as a seed whose
/// payload was the benign part content `v` (FIX-3B.md D-4); since FORM-CHANNEL.md the import
/// mutates the part that carries the attack (its field NAME), so it has points again.
#[test]
fn zero_point_seeds_are_pinned_by_group() {
    let expected: &[(&str, &[&str])] = &[
        ("B", &["xss-js-sink-invocation-query"]),
        (
            "D",
            &[
                "mp-xss-lf",
                "xss-document-cookie-bracket-query",
                "xss-eval-cookie",
                "xss-f4-lf-inside-scheme",
                "xss-f4-line-comment-newline",
                "xss-f4-param-space-after-colon",
                "xss-f4-tab-inside-scheme",
                "xss-graphql-raw-body-encoded",
                "xss-mutation-tag-break",
                "xss-script-tag-query",
                "xss-wire-json-unicode-svg-onload",
                "xss-apptag-no-separator",
                "xss-apptag-slash-separator",
                "xss-apptag-accepted-fp-code-string",
                "xss-apptag-accepted-fp-two-groups",
                "xss-apptag-jsurl-space-paren",
                "xss-apptag-jsurl-comma-callee",
                "xss-apptag-jsurl-template",
                "xss-apptag-jsurl-space-between-groups",
                "xss-apptag-jsurl-iife-function",
                "xss-apptag-jsurl-feff",
                "xss-apptag-jsurl-leading-space",
                "xss-apptag-jsurl-header",
                "xss-apptag-jsurl-json",
                "xss-apptag-jsurl-multipart-name",
                "mp-canon-r1-attacker-marker-fallback",
            ],
        ),
        (
            "E",
            &[
                "xss-data-html-uri-query",
                "xss-document-cookie-query",
                "xss-entity-lpar-handler",
                "xss-innerhtml-query",
                "xss-js-sink-call-query",
                "xss-mutation-nul-split-b64-path",
                "xss-mutation-tag-break-b64-path",
                "xss-script-tag-b64",
            ],
        ),
        (
            "F",
            &[
                "xss-apptag-fffd-filler-quote-pct-ff",
                "xss-apptag-fffd-filler-tag-pct-ff",
                "xss-apptag-multipart-name-onpageshow",
                "xss-canon-r1-proto-paren-string-ff",
                "xss-canon-r1-proto-paren-group-ff",
                "xss-canon-r1-attr-body-word-ff",
                "xss-canon-r1-attr-body-first-ff",
            ],
        ),
    ];
    let all = prepared_corpus();
    let mut zero: Vec<(&str, &str)> =
        all.iter().filter(|(_, p)| p.points == 0).map(|(id, _)| (group_of(id), id.as_str())).collect();
    zero.sort();
    let mut want: Vec<(&str, &str)> = expected.iter().flat_map(|(g, ids)| ids.iter().map(move |id| (*g, *id))).collect();
    want.sort();
    assert_eq!(zero, want, "the zero-point corpus seeds changed (lexer / plausibility / forms): update this list and PR-6b.md");
    assert_eq!(zero.len(), 42);
}
