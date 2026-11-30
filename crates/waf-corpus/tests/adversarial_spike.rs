// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! F1 PR-0 spike: run the [D]
//! mutator candidates of §2.3 through the REAL corpus pipeline at PL1-3 before any
//! mutator is written, so the PR-3 / PR-6 priorities rest on measured outcomes.
//!
//! - `spike_controls` (always runs): the two control vectors — G-1 `UNION/**/SELECT`
//!   and a backtick-call `onerror=` handler — must block at C2 (`score ≥ T`) at every
//!   PL. Bites if either control regresses.
//! - `spike_report` (`#[ignore]`): runs every candidate and prints a markdown table.
//!   It asserts nothing: the outcomes are hypotheses, not expectations.
//!   `cargo test -p waf-corpus --test adversarial_spike spike_report -- --ignored --nocapture`
//!
//! Outcome classes (plan §2.4): `B0` no rule fires; `B1` something fires but the C2
//! score is below `RECOMMENDED_THRESHOLD`; `B1-inc` is a B1 whose score comes only
//! from modules other than the targeted one; `BLOCKED` otherwise (a Reject — parser
//! limit or smuggling — also counts as blocked).

use waf_corpus::{
    run_case, run_case_with, Case, CaseOutcome, Expect, Field, Module, RunResult, Verdict,
    RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD,
};

const PLS: [u8; 3] = [1, 2, 3];

/// A spike candidate: inline `Case` plus a short channel label for the table.
struct Candidate {
    case: Case,
    channel: &'static str,
}

const fn query(id: &'static str, module: Module, value: &'static str) -> Candidate {
    Candidate {
        case: Case {
            id,
            module,
            field: Field::Query { name: "id", value },
            min_pl: 1,
            expect: Expect::Triggers,
            rules: &[],
            desc: "F1 PR-0 spike candidate",
        },
        channel: "query",
    }
}

const CONTROL_UNION_COMMENT: Candidate =
    query("spike-ctl-union-block-comment", Module::Sqli, "1 UNION/**/SELECT 1,2");
const CONTROL_ONERROR_BACKTICK: Candidate =
    query("spike-ctl-onerror-backtick", Module::Xss, "<img src=x onerror=alert`1`>");

/// The PR-0 table, in plan order (the two controls last).
fn candidates() -> Vec<Candidate> {
    vec![
        query("spike-s2-union-paren", Module::Sqli, "1 UNION(SELECT 1,2)"),
        query("spike-s3-union-distinct", Module::Sqli, "1 UNION DISTINCT SELECT 1,2"),
        Candidate {
            case: Case {
                id: "spike-s1-union-line-comment",
                module: Module::Sqli,
                field: Field::RawQuery("id=1%20UNION%23x%0aSELECT%201,2"),
                min_pl: 1,
                expect: Expect::Triggers,
                rules: &[],
                desc: "F1 PR-0 spike candidate",
            },
            channel: "raw-query",
        },
        query("spike-s4-taut-string", Module::Sqli, "' OR 'ab'='ab"),
        query("spike-s4-taut-between", Module::Sqli, "' OR 2 BETWEEN 1 AND 3-- -"),
        query("spike-x1-onpageshow", Module::Xss, "<body onpageshow=alert(1)>"),
        query(
            "spike-x1-svg-animate-onbegin",
            Module::Xss,
            "<svg><animate onbegin=alert(1) attributeName=x dur=1s>",
        ),
        // X1 with sinks OUTSIDE every XSS sink rule (`xss.rs:51` eval, `:63`
        // alert/confirm/prompt, `:74` .call/.apply/.bind): checks whether the PL2-3 B1
        // above is only an artefact of `alert(`.
        query("spike-x1-onpageshow-print", Module::Xss, "<body onpageshow=print()>"),
        query("spike-x1-onpageshow-fetch", Module::Xss, "<body onpageshow=fetch(name)>"),
        query("spike-x1-onpageshow-location", Module::Xss, "<body onpageshow=location=name>"),
        query(
            "spike-x1-onbegin-print",
            Module::Xss,
            "<svg><animate onbegin=print() attributeName=x dur=1s>",
        ),
        query(
            "spike-x1-onbegin-fetch",
            Module::Xss,
            "<svg><animate onbegin=fetch(name) attributeName=x dur=1s>",
        ),
        query(
            "spike-x1-onbegin-location",
            Module::Xss,
            "<svg><animate onbegin=location=name attributeName=x dur=1s>",
        ),
        query("spike-x2-js-uri-backtick", Module::Xss, "<a href=\"javascript:alert`1`\">x</a>"),
        // famiglia 4: the same vector WITHOUT a backtick, so `rce-backtick` cannot score it.
        query("spike-x2-js-uri-assign", Module::Xss, "<a href=javascript:location=name>x</a>"),
        CONTROL_ONERROR_BACKTICK,
        CONTROL_UNION_COMMENT,
    ]
}

fn ran(result: RunResult, id: &str, pl: u8) -> CaseOutcome {
    match result {
        RunResult::Ran(outcome) => outcome,
        RunResult::Skipped => panic!("[{id}] skipped at PL{pl} (min_pl is 1)"),
    }
}

/// Run a case at `pl` under C2 weights and classify it.
fn classify_c2(case: &Case, pl: u8) -> (CaseOutcome, &'static str) {
    let c2 = ran(run_case_with(case, pl, RECOMMENDED_SEVERITY), case.id, pl);
    let class = if c2.verdict != Verdict::Allow || c2.score >= RECOMMENDED_THRESHOLD {
        "BLOCKED"
    } else if !c2.triggered {
        "B0"
    } else if c2.contributions.iter().all(|c| c.module != case.module.name()) {
        // B1-incidental: the score comes only from OTHER modules (plan §2.4).
        "B1-inc"
    } else {
        "B1"
    };
    (c2, class)
}

#[test]
fn spike_controls() {
    for control in [CONTROL_UNION_COMMENT, CONTROL_ONERROR_BACKTICK] {
        for pl in PLS {
            let (c2, class) = classify_c2(&control.case, pl);
            assert_eq!(
                class, "BLOCKED",
                "[{}] control must block at C2 (score >= {}) at PL{pl}: score={} rules={:?}",
                control.case.id, RECOMMENDED_THRESHOLD, c2.score, c2.matched_rules
            );
        }
    }
}

#[test]
#[ignore = "spike report: prints hypotheses, asserts nothing; run with --ignored --nocapture"]
fn spike_report() {
    println!();
    println!("| candidato | canale | PL | regole | score | score C2 | esito |");
    println!("|---|---|---|---|---|---|---|");
    for cand in candidates() {
        let payload = match cand.case.field {
            Field::Query { value, .. } => value,
            Field::RawQuery(qs) => qs,
            _ => unreachable!("spike candidates use query / raw-query only"),
        };
        for pl in PLS {
            let default = ran(run_case(&cand.case, pl), cand.case.id, pl);
            let (c2, class) = classify_c2(&cand.case, pl);
            let rules =
                if c2.matched_rules.is_empty() { "—".to_string() } else { c2.matched_rules.join(", ") };
            println!(
                "| `` {} `` | {} | {pl} | {rules} | {} | {} | {class} |",
                payload.replace('|', "\\|"),
                cand.channel,
                default.score,
                c2.score
            );
        }
    }
}
