// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The SQL lexer is lossless on every SQLi payload of the seeds and of the corpus, in
//! every context and in the auto-detected one.

use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::seeds;
use waf_adversarial::sql_lex::{lex, lex_auto, render, LexContext};
use waf_adversarial::Probe;
use waf_corpus::{cases, Module};

fn sqli_payloads() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = seeds::load(&default_seeds_dir(), "sqli")
        .expect("shipped seeds load")
        .seeds
        .into_iter()
        .map(|s| (s.id, s.probe.payload))
        .collect();
    let seeded = out.len();
    for case in cases::all().into_iter().filter(|c| c.module == Module::Sqli) {
        if let Ok(probe) = Probe::from_corpus_field(&case.field) {
            out.push((format!("corpus:{}", case.id), probe.payload));
        }
    }
    assert!(seeded > 50 && out.len() > seeded, "seeds {seeded}, total {}", out.len());
    out
}

#[test]
fn round_trip_on_all_sqli_seed_and_corpus_payloads() {
    let mut failures = Vec::new();
    let payloads = sqli_payloads();
    for (id, p) in &payloads {
        for ctx in [LexContext::Code, LexContext::InSingle, LexContext::InDouble] {
            if render(&lex(p, ctx)) != *p {
                failures.push(format!("{id} ({ctx}): {p:?}"));
            }
        }
        let (ctx, tokens) = lex_auto(p);
        if render(&tokens) != *p {
            failures.push(format!("{id} (auto {ctx}): {p:?}"));
        }
    }
    assert!(failures.is_empty(), "lexer not lossless on:\n{}", failures.join("\n"));
}

/// Robustness beyond SQLi: every text payload of the whole corpus (XSS, path, headers,
/// multipart framing, …) lexes losslessly too.
#[test]
fn round_trip_on_whole_corpus() {
    let mut n = 0;
    for case in cases::all() {
        if let Ok(probe) = Probe::from_corpus_field(&case.field) {
            for ctx in [LexContext::Code, LexContext::InSingle, LexContext::InDouble] {
                assert_eq!(render(&lex(&probe.payload, ctx)), probe.payload, "[{}] {ctx}", case.id);
            }
            n += 1;
        }
    }
    assert!(n > 400);
}
