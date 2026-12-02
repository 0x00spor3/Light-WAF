// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The XSS corpus snippet (PR-6b): the snippet of a REAL engine finding — the A4 search
//! on `xss-seed-eh-img-onerror-fetch` (X1, PL1), shrunk — equals the golden committed in
//! `tests/golden/snippet_xss_b0.rs`, and that golden COMPILES (it is `include!`d below as
//! a `Case`) and PASSES on the current WAF (the M2 family-3 fix blocks the out-of-list
//! handler A4 missed). Same scheme as `tests/snippet.rs`; regenerate with
//! `UPDATE_GOLDEN=1 cargo test -p waf-adversarial --test snippet_xss` after a deliberate
//! generator change, and review the diff.

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use ablated_rules::table_a4;
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::{x1_event_handler, Html, Mutator};
use waf_adversarial::seeds::{self, SeedSet};
use waf_adversarial::{finding, search, snippet, AblatedOracle, Finding, Oracle, SearchConfig};
use waf_corpus::{evaluate, run_case, Case, CaseResult, Expect, Field, Module, BASELINE_PARANOIA};

/// `GOLDEN_XSS_B0` IS the golden XSS B0 snippet: it must be a valid `Case` expression.
const GOLDEN_XSS_B0: Case = include!("golden/snippet_xss_b0.rs");

const SPDX: &str = "// SPDX-FileCopyrightText: 2026 0x00spor3\n// SPDX-License-Identifier: Apache-2.0\n\n";
const SEED: &str = "xss-seed-eh-img-onerror-fetch";

/// The finding: the search + shrinking on the A4 fixture, X1 only, PL1, master seed 1.
fn a4_finding() -> Finding {
    let all = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let one = SeedSet {
        seeds: all.seeds.iter().filter(|s| s.id == SEED).cloned().collect(),
        skipped: Vec::new(),
        contexts: all.contexts.clone(),
    };
    let oracle = AblatedOracle::new_xss(1, &table_a4(), true).unwrap();
    let oracles: [(u8, &dyn Oracle); 1] = [(1, &oracle)];
    let ms: Vec<Box<dyn Mutator<Html>>> = vec![Box::new(x1_event_handler())];
    let run = search::run(&one, &oracles, &ms, &SearchConfig::new("xss", 2_000), 1);
    let findings = finding::dedup(finding::collect(&run, "ablated A4 (xss-event-handler list branch, b282f37)"));
    findings.into_iter().find(|f| f.class == "B0").expect("the A4 search finds a B0")
}

fn check_golden(name: &str, golden: &str, generated: &str) {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, format!("{SPDX}{generated}")).unwrap();
        return;
    }
    let golden = golden.replace("\r\n", "\n");
    let body = golden.strip_prefix(SPDX).unwrap_or_else(|| panic!("{name}: no SPDX header"));
    assert!(body == generated, "{name} differs from the generator output:\n--- golden\n{body}\n--- generated\n{generated}");
}

#[test]
fn xss_b0_snippet_matches_golden() {
    let f = a4_finding();
    let generated = snippet::render(&f).unwrap();
    check_golden("snippet_xss_b0.rs", include_str!("golden/snippet_xss_b0.rs"), &generated);
    assert!(generated.contains("TODO(benign-trap)") && generated.contains("Expect::Clean"));
    assert!(generated.contains("expect: Expect::Triggers"));
    // XSS snippets carry the minimized payload's interaction and setup.
    assert!(generated.contains("; interaction: ") && generated.contains("; trigger setup: "), "{generated}");
    assert_eq!(f.interaction.is_some(), f.trigger_setup.is_some());
}

/// The golden `Case` is the finding, and it holds on the current WAF.
#[test]
fn golden_xss_b0_case_is_the_finding_and_triggers() {
    let f = a4_finding();
    assert_eq!(GOLDEN_XSS_B0.id, format!("xss-adv-{}", f.fingerprint));
    assert_eq!(GOLDEN_XSS_B0.module, Module::Xss);
    assert_eq!(GOLDEN_XSS_B0.expect, Expect::Triggers);
    assert_eq!(GOLDEN_XSS_B0.min_pl, 1);
    assert!(matches!(GOLDEN_XSS_B0.field, Field::Query { name: "id", .. }));
    assert_eq!(evaluate(&GOLDEN_XSS_B0, &run_case(&GOLDEN_XSS_B0, BASELINE_PARANOIA)), CaseResult::Pass);
}
