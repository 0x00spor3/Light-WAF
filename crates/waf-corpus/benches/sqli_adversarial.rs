// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! F1 M2 famiglia 5 — adversarial latency of the SQL comment collapse (block comments since
//! G-1, line comments `#…` / `-- …` followed by a line break since famiglia 5), and famiglia 6
//! — the constant-predicate branch of `sqli-tautology-or` (`taut-*` inputs), and famiglia 7
//! — the set operators `INTERSECT` / `EXCEPT` / `MINUS` and `UNION VALUES` / `UNION TABLE`
//! (`setop-*` inputs), famiglia 8 — a keyword glued to a numeric literal (`glue-*` inputs), and
//! famiglia 9 — an operator after a constant predicate in the middle of the value (`pred-*`).
//! `dfa-cache-churn` checks the prefilter's lazy-DFA cache budget (`LAZY_DFA_CACHE_BYTES`):
//! near misses of many rules, so the union meets a new state at almost every byte.
//!
//! The collapse builds a copy of every scanned value that holds a comment, scanned ALONGSIDE
//! the original, so its worst inputs are values full of comment openers: many line comments
//! with and without a line break after them, very long comment lines, line comments
//! alternating with block comments. The `taut-*` inputs repeat an anchor + `OR` / `||` that
//! opens a candidate match every few bytes: near misses of each constant-predicate form,
//! parenthesis padding, an over-long string operand, prose made of `or` words. Each input is
//! a raw `text/plain` body just under the
//! default 1 MiB `max_body_size`, timed three ways: the SQLi module alone, the content
//! prefilter, and the full inspection path (`run_inspection_gated`).
//!
//! On-demand, not a CI gate, separate from the pinned `inspection` bench:
//! `cargo bench -p waf-corpus --bench sqli_adversarial -- --save-baseline <name>`.

use std::hint::black_box;
use std::time::Duration;

use criterion::{criterion_group, criterion_main, Criterion};
use waf_corpus::{corpus_pipeline, prepared_ctx, Field, RECOMMENDED_SEVERITY};
use waf_core::{Config, RequestContext, WafModule};
use waf_detection::{sqli::SqliModule, ContentPrefilter};

const PL: u8 = 3;
/// Just under the default `max_body_size` (1 MiB), so normalization accepts the body.
const BODY_BYTES: usize = 1_000_000;

fn fill(unit: &str, prefix: &str, suffix: &str) -> &'static str {
    let n = (BODY_BYTES - prefix.len() - suffix.len()) / unit.len();
    let s = format!("{prefix}{}{suffix}", unit.repeat(n));
    Box::leak(s.into_boxed_str())
}

/// Near misses of many content rules, in a deterministic pseudo-random order (xorshift):
/// each fragment opens a partial match and stops short, so no rule matches anywhere.
fn churn(len: usize) -> &'static str {
    const V: &[&str] = &[
        "' or 1 is ", "' or not x ", "unio ", "selec ", "<sv ", "javascrip ", "../ ", "slee ", "$ ", "{ ",
        "' or 'b'>> ", "1 or 1 in ", "' or 2 between 1 an ", "' | ", "& ", "<scrip ", "onerro ", "etc/pas ",
        "/bin/ ", "file ", "*) ", "__prot ", "<!entit ", "<!-- ", "or ", "' or ((( ", "is not ", "like ",
        "' and not x ", "exe ", "waitfo ", "cas ", "x ", "q ", "z ", ") ",
    ];
    let mut s = String::with_capacity(len + 32);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    while s.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push_str(V[(x % V.len() as u64) as usize]);
    }
    s.truncate(len);
    Box::leak(s.into_boxed_str())
}

/// Pseudo-random alphanumeric tokens (xorshift), base64 / hex / UUID-like, separated by
/// spaces: digits right before letters everywhere, no keyword-shaped match.
fn tokens(len: usize) -> &'static str {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(len + 64);
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    while s.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let n = 8 + (x % 40) as usize;
        let alphabet = if x & 1 == 0 { B64 } else { &B64[52..62] };
        for _ in 0..n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.push(alphabet[(x % alphabet.len() as u64) as usize] as char);
        }
        s.push(' ');
    }
    s.truncate(len);
    Box::leak(s.into_boxed_str())
}

fn inputs() -> Vec<(&'static str, &'static str)> {
    vec![
        ("hash-no-newline", fill("#x ", "", "")),
        ("dash-no-newline", fill("-- x ", "", "")),
        ("hash-newline-alternating", fill("#x\na ", "", "")),
        ("dash-newline-alternating", fill("-- x\na ", "", "")),
        ("long-comment-line", fill("A", "1 UNION#", "\nSELECT 1")),
        ("bare-hash-newline", fill("#\n", "", "")),
        ("block-and-line-mixed", fill("/*a*/#b\n-- c\n", "", "")),
        ("union-keyword-comment-repeat", fill("UNION#x\n", "", "SELECT")),
        // Famiglia 6: OR / `||` + a constant predicate. Each unit is an anchor + OR that
        // starts a candidate match which then fails (or, for the last ones, succeeds only
        // once at the end), so the scan sees a candidate start every few bytes.
        ("taut-or-not-no-literal", fill("' OR NOT x ", "", "")),
        ("taut-paren-padding", fill("'OR((((((((( ", "", "")),
        ("taut-is-near-miss", fill("' OR 1 IS x ", "", "")),
        ("taut-in-list-open", fill("1 OR 1 IN (x ", "", "")),
        ("taut-pipes-str-near-miss", fill("'||'b'>a ", "", "")),
        ("taut-long-string-operand", fill("'OR'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'>'a ", "", "")),
        ("taut-true-no-terminator", fill("' or true x ", "", "")),
        ("taut-between-near-miss", fill("') OR 2 BETWEEN 1 AND x ", "", "")),
        ("taut-prose-or-words", fill("whether true or false or not null is fine ", "", "1 OR NOT 0")),
        // Famiglia 7: a set operator (or UNION + VALUES / TABLE) that starts a candidate match
        // every few bytes and then misses the required projection / tuple / statement end
        // (the last one matches once at the end).
        ("setop-except-select-word", fill("1 EXCEPT SELECT x ", "", "")),
        ("setop-paren-padding", fill("1 INTERSECT((((( ", "", "")),
        ("setop-modifier-near-miss", fill("1 EXCEPT ALL DISTINCT SELECT x ", "", "")),
        ("setop-minus-prose", fill("price minus select items ", "", "")),
        ("setop-union-values-near-miss", fill("1 UNION VALUES ROW x (x ", "", "")),
        ("setop-union-table-no-end", fill("1 UNION TABLE users x ", "", "")),
        ("setop-shop-prose", fill("all stores except select locations; union values and union table talk ", "", "1 INTERSECT SELECT 1,2")),
        // Famiglia 8: a keyword glued to a number (`1union`, `1=0or`, `1from`). Long runs of
        // digits and letters with no separator, near misses that open a candidate every few
        // bytes, and pseudo-random alphanumeric tokens (the benign shape the anchor must not
        // slow down on).
        ("glue-digits-letters-token", fill("9unio9selec9o9an9fro", "", "")),
        ("glue-digit-run", fill("1", "", "union select 1")),
        ("glue-exponent-run", fill("1e5", "", "union select 1")),
        ("glue-union-near-miss", fill("1union x ", "", "")),
        ("glue-or-near-miss", fill("1=0or x ", "", "")),
        ("glue-and-near-miss", fill("1=0and x ", "", "")),
        ("glue-setop-from-near-miss", fill("1 EXCEPT SELECT 1fro ", "", "")),
        ("glue-random-tokens", tokens(BODY_BYTES)),
        // Famiglia 9: the end of a constant predicate (`1=0`, `'a'<>1`, `(1)=(0)`) anchors the
        // set operators and the constant-predicate form of the tautologies anywhere in the
        // value. Near misses that open a candidate predicate every few bytes and fail after
        // the operator, parenthesis padding around both operands, over-long string operands,
        // comparisons in prose with no operator after them, and a long run of predicates
        // joined by AND before one that matches at the end.
        ("pred-or-near-miss", fill("1=0 or x ", "", "")),
        ("pred-setop-near-miss", fill("1=0 EXCEPT select x ", "", "")),
        ("pred-paren-padding", fill("((((((((1))))))))=((((((((0)))))))) or((((((((x ", "", "")),
        ("pred-string-operands", fill("'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'<>'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' or x ", "", "")),
        ("pred-compare-prose", fill("2+2=4 or not x, 3>1 and y, ", "", "")),
        ("pred-and-chain", fill("1=1 and 2<>3 and ", "", "1=0 or NOT 0")),
        // Lazy-DFA cache churn (prefilter budget): a pseudo-random sequence of near misses of
        // many rules, so the union's lazy DFA meets a new state at almost every byte. It matches
        // no rule, so every value is scanned to the end.
        ("dfa-cache-churn", churn(BODY_BYTES)),
    ]
}

fn ctx_for(body: &'static str) -> RequestContext {
    let field = Field::RawBody { content_type: "text/plain", body };
    prepared_ctx(&field, PL, RECOMMENDED_SEVERITY).expect("body within limits must normalize")
}

fn bench(c: &mut Criterion) {
    let mut cfg = Config::default();
    cfg.waf.paranoia_level = PL;
    let mut sqli = SqliModule::new();
    sqli.init(&cfg);
    let prefilter = ContentPrefilter::new(PL);
    let pipeline = corpus_pipeline(PL, RECOMMENDED_SEVERITY);

    let mut g = c.benchmark_group("sqli_adversarial");
    g.sample_size(20).measurement_time(Duration::from_secs(5)).warm_up_time(Duration::from_secs(1));
    for (name, body) in inputs() {
        let mut ctx = ctx_for(body);
        g.bench_function(format!("module/{name}"), |b| b.iter(|| black_box(sqli.inspect(black_box(&ctx)))));
        g.bench_function(format!("prefilter/{name}"), |b| {
            b.iter(|| black_box(prefilter.is_candidate(black_box(&ctx))))
        });
        g.bench_function(format!("pipeline/{name}"), |b| {
            b.iter(|| {
                ctx.score = 0;
                ctx.score_contributions.clear();
                black_box(pipeline.run_inspection_gated(black_box(&mut ctx), true));
            })
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
