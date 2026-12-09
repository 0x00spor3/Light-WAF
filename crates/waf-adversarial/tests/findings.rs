// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Findings (F1 plan PR-5a): the S10 backend assumption (real pipeline), the determinism
//! of `findings.jsonl` / `report.md`, `--replay` of every finding (and its failure on a
//! tampered one), and the ordering / deduplication rules. The tests that only need some
//! bypass to exist run on the A7 fixture, not on the real WAF (M2 famiglia 6).

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use waf_adversarial::ablated::{collapse_sql_comments, sqli_rules};
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::finding::{self, Finding};
use waf_adversarial::mutator::{sqli_mutators, Backend, Encoding};
use waf_adversarial::search::{self, Run, SearchConfig};
use waf_adversarial::seeds::{self, SeedSet};
use waf_adversarial::sql_lex::{lex, Kind, LexContext};
use waf_adversarial::{replay, report, AblatedOracle, Channel, Class, Decision, Oracle, PipelineOracle, Probe};

const MASTER: u64 = 1;
const ORACLE: &str = "real pipeline";

fn shipped() -> SeedSet {
    seeds::load(&default_seeds_dir(), "sqli").expect("shipped seeds load")
}

fn real_run(set: &SeedSet, pls: &[u8], budget: u64) -> Run {
    let oracles: Vec<PipelineOracle> = pls.iter().map(|&pl| PipelineOracle::new(pl)).collect();
    let refs: Vec<(u8, &dyn Oracle)> = oracles.iter().map(|o| (o.pl(), o as &dyn Oracle)).collect();
    search::run(set, &refs, &sqli_mutators(), &SearchConfig::new("sqli", budget), MASTER)
}

/// The A7 fixture (`sqli-tautology-or` / `-and` before M2 famiglia 6, current collapse) at
/// `pl`. The tests that only need SOME findings run on it, not on the real WAF: a test
/// that needs "an open bypass" must not break when a family is fixed (the real WAF had
/// only the set-operator family left open after famiglia 6).
fn fixture_oracle(pl: u8) -> AblatedOracle {
    AblatedOracle::new(pl, &ablated_rules::table_a7(), Some(collapse_sql_comments)).unwrap()
}

fn fixture_run(set: &SeedSet, pls: &[u8], budget: u64) -> Run {
    let oracles: Vec<AblatedOracle> = pls.iter().map(|&pl| fixture_oracle(pl)).collect();
    let refs: Vec<(u8, &dyn Oracle)> = oracles.iter().map(|o| (o.pl(), o as &dyn Oracle)).collect();
    search::run(set, &refs, &sqli_mutators(), &SearchConfig::new("sqli", budget), MASTER)
}

// ── S10: the assumption depends on (encoding, target channel) ─────────────────────

/// The PR-4 finding `sqli-information-schema-b64` → cookie: the base64 value is B0 only
/// in a cookie, which the normalizer does not base64-decode by design, so the bypass
/// assumes the APPLICATION decodes that cookie. It is no longer labelled `none` (nor
/// MySQL / Postgres, the PR-5b gate's set); the same value in a query, an `x-*` header
/// and a JSON leaf stays BLOCKED. Bite: an S10 that declares `None` again fails here.
#[test]
fn base64_moved_into_a_cookie_assumes_the_app_decodes_it() {
    let set = shipped();
    let seed = set.seeds.iter().find(|s| s.id == "sqli-information-schema-b64").unwrap().clone();
    let one = SeedSet { seeds: vec![seed.clone()], skipped: Vec::new(), contexts: set.contexts.clone() };
    let run = real_run(&one, &[1], 2_000);
    let r = &run.runs[0];
    let hit = r.first_b0.as_ref().expect("B0 in a cookie, as in PR-4");
    assert!(matches!(hit.probe.channel, Channel::Cookie { .. }), "{hit:?}");
    assert!(hit.backends().contains(&Backend::AppDecode(Encoding::Base64)), "{:?}", hit.chain);

    let f = finding::collect(&run, ORACLE).into_iter().find(|f| f.channel_type == "cookie").expect("a finding");
    assert_eq!(f.assumption, "app-decodes-base64", "{f:#?}");
    assert!(!["none", "mysql", "postgres"].contains(&f.assumption.as_str()));
    assert_eq!(f.class, "B0");

    let pl1 = PipelineOracle::new(1);
    for channel in [Channel::query("id"), Channel::header("x-adv"), Channel::Json { path: vec!["a".into(), "b".into()] }] {
        let e = pl1.eval(&Probe::new(channel.clone(), f.payload.clone()));
        assert_eq!(e.verdict, Decision::Block, "{channel}: {e:?}");
    }
}

// ── findings.jsonl / report.md ────────────────────────────────────────────────────

/// Same master seed → byte-identical `findings.jsonl` and `report.md`; every line parses
/// back to the same finding; the list is sorted and deduplicated by fingerprint; and every
/// finding replays exactly on the oracle that found it. The run is on the A7 fixture
/// ([`fixture_run`]): on the real WAF it needed open gaps to have ≥ 20 findings.
#[test]
fn findings_are_deterministic_and_replay_on_their_oracle() {
    let set = shipped();
    let a = fixture_run(&set, &[1, 2, 3], 60);
    let b = fixture_run(&set, &[1, 2, 3], 60);
    let fa = finding::dedup(finding::collect(&a, ORACLE));
    let fb = finding::dedup(finding::collect(&b, ORACLE));
    assert!(finding::to_jsonl(&fa) == finding::to_jsonl(&fb), "findings.jsonl differs between two runs");
    assert!(report::render(&a, ORACLE) == report::render(&b, ORACLE), "report.md differs between two runs");
    assert!(fa.len() >= 20, "only {} findings: vacuous", fa.len());

    let jsonl = finding::to_jsonl(&fa);
    assert_eq!(jsonl.lines().count(), fa.len());
    for (line, f) in jsonl.lines().zip(&fa) {
        assert_eq!(&Finding::parse_one(line).unwrap(), f);
    }
    let keys: Vec<(u8, &str)> = fa.iter().map(|f| (f.pl, f.fingerprint.as_str())).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    sorted.dedup_by_key(|k| k.1);
    assert_eq!(keys, sorted, "sorted by (module, PL, fingerprint), one line per fingerprint");

    let oracles: Vec<AblatedOracle> = (1..=3).map(fixture_oracle).collect();
    let ms = sqli_mutators();
    for f in &fa {
        let diffs = replay::replay(f, &set, &oracles[usize::from(f.pl) - 1], &ms);
        assert!(diffs.is_empty(), "{} does not replay: {diffs:#?}", f.fingerprint);
        // The token pass never glues words, unpairs parentheses or opens a region.
        let ctx = match f.context.as_str() {
            "code" => LexContext::Code,
            "in-single" => LexContext::InSingle,
            "in-double" => LexContext::InDouble,
            _ => LexContext::Unknown,
        };
        let parens = |p: &str| {
            let t = lex(p, ctx);
            (t.iter().filter(|t| t.kind == Kind::LParen).count() as i64)
                - (t.iter().filter(|t| t.kind == Kind::RParen).count() as i64)
        };
        assert_eq!(parens(&f.payload), parens(&f.chain_payload), "{f:#?}");
        assert!(f.payload.len() <= f.found_payload.len() || f.chain.len() < f.found_chain.len(), "{f:#?}");
    }
    let report = report::render(&a, ORACLE);
    assert!(report.contains("## Distinct bypasses by fingerprint"));
    assert!(report.contains(&format!("**{} distinct fingerprints**", fa.iter().filter(|f| !f.out_of_scope).count())));
    assert!(report.contains(&format!("fingerprint `{}`", fa[0].fingerprint)));
    println!("{} findings by fingerprint", fa.len());
}

/// `report.md` shows the FINDING's assumption (findings.jsonl, the gate) next to the
/// minimized form, labelled apart from the found chain's backend: a stacked query is
/// `multi-statement` there although no chain step assumes it. Bite: a report that labels
/// the minimized form with the chain's backends shows `none`.
///
/// The stacked bypass `sqli-seed-stacked` used to reach on the real pipeline was the S1
/// line comment (`;-- ` + LF + `DROP`), closed by M2 famiglia 5; no other stacked bypass is
/// reached within the budget. The report labelling does not depend on the WAF, so the run
/// is made on the A5 fixture (the pre-famiglia-5 collapse, block comments only), which
/// still has it.
#[test]
fn report_shows_the_finding_assumption_of_a_stacked_query() {
    let set = shipped();
    let seed = set.seeds.iter().find(|s| s.id == "sqli-seed-stacked").unwrap().clone();
    let one = SeedSet { seeds: vec![seed], skipped: Vec::new(), contexts: set.contexts.clone() };
    let a5: Vec<AblatedOracle> = (1..=3)
        .map(|pl| AblatedOracle::new(pl, &sqli_rules(), Some(ablated_rules::collapse_sql_block_comments)).unwrap())
        .collect();
    let refs: Vec<(u8, &dyn Oracle)> = a5.iter().zip(1u8..).map(|(o, pl)| (pl, o as &dyn Oracle)).collect();
    let run = search::run(&one, &refs, &sqli_mutators(), &SearchConfig::new("sqli", 2_000), MASTER);
    let findings = finding::dedup(finding::collect(&run, ORACLE));
    let f = findings.iter().find(|f| f.assumption == "multi-statement").expect("a stacked finding");
    assert!(f.chain.iter().all(|s| s.backend == "none"), "the chain does not assume it: {:?}", f.chain);
    let report = report::render(&run, ORACLE);
    let minimized = format!("fingerprint `{}` — finding assumption multi-statement", f.fingerprint);
    assert!(report.contains(&minimized), "{report}");
    assert!(report.contains("found-chain backend none"), "{report}");
    assert!(report.contains(&format!("| `{}` | {} |", f.fingerprint, f.pl)), "{report}");
    assert!(report.contains("multi-statement"), "{report}");
}

/// `--replay` fails, with a readable difference, on a finding that no longer holds: a
/// tampered payload, score, PRNG state or fingerprint.
#[test]
fn replay_reports_differences() {
    let set = shipped();
    let run = fixture_run(&set, &[1], 60);
    let f = finding::dedup(finding::collect(&run, ORACLE))
        .into_iter()
        .find(|f| !f.chain.is_empty() && !f.token_deletions.is_empty())
        .expect("a finding with a chain and token deletions");
    let pl1 = fixture_oracle(1);
    let ms = sqli_mutators();
    assert_eq!(replay::replay(&f, &set, &pl1, &ms), Vec::<String>::new());

    let mut payload = f.clone();
    payload.payload.push(' ');
    let d = replay::replay(&payload, &set, &pl1, &ms);
    assert!(d.iter().any(|l| l.starts_with("payload:")), "{d:?}");

    let mut score = f.clone();
    score.score += 1;
    assert!(replay::replay(&score, &set, &pl1, &ms).iter().any(|l| l.starts_with("score:")));

    // A recorded point the recorded PRNG state does not pick.
    let mut point = f.clone();
    point.chain[0].point = (point.chain[0].point + 1) % point.chain[0].of.max(2);
    let d = replay::replay(&point, &set, &pl1, &ms);
    assert!(d.iter().any(|l| l.starts_with("chain: step 0")), "{d:?}");
    let mut state = f.clone();
    state.chain[0].rng_state = "0".repeat(64);
    assert!(replay::replay(&state, &set, &pl1, &ms).iter().any(|l| l.contains("all-zero")));

    let mut fp = f.clone();
    fp.fingerprint = "0000000000000000".to_string();
    assert!(replay::replay(&fp, &set, &pl1, &ms).iter().any(|l| l.starts_with("fingerprint:")));

    assert!(Finding::parse_one(&format!("{}\n{}\n", f.to_json(), f.to_json())).unwrap_err().contains("exactly one"));
    assert!(Finding::parse_one("").is_err());
}

/// Deduplication keeps the SHORTEST payload per fingerprint, the first in input order on
/// a tie, and orders by (module, PL, fingerprint).
#[test]
fn dedup_keeps_the_shortest_then_the_first() {
    let set = shipped();
    let run = fixture_run(&set, &[1], 25);
    let base = finding::collect(&run, ORACLE).into_iter().next().expect("a finding");
    let mk = |fp: &str, pl: u8, payload: &str, seed: &str| {
        let mut f = base.clone();
        f.fingerprint = fp.to_string();
        f.pl = pl;
        f.payload = payload.to_string();
        f.seed_id = seed.to_string();
        f
    };
    let out = finding::dedup(vec![
        mk("bb", 1, "longer one", "s1"),
        mk("aa", 2, "x", "s2"),
        mk("bb", 1, "short", "s3"),
        mk("bb", 1, "tieee", "s4"),
        mk("aa", 1, "y", "s5"),
    ]);
    let got: Vec<(&str, u8, &str)> = out.iter().map(|f| (f.fingerprint.as_str(), f.pl, f.seed_id.as_str())).collect();
    assert_eq!(got, [("aa", 1, "s5"), ("bb", 1, "s3"), ("aa", 2, "s2")]);
    assert_eq!(Class::of(&PipelineOracle::new(1).eval(&Probe::new(Channel::query("id"), "1")), "sqli"), Class::B0);
}

/// Same fingerprint, the SHORTER hit conditional (`app-decodes-base64`), the longer one
/// unconditional (`none`): the `none` one is kept — the PR-5b gate keeps only
/// none / mysql / postgres, so keeping the shorter would hide an unconditional bypass —
/// and the kept finding lists both assumptions. Then `exact` beats `attack-equivalent`
/// at equal assumption, and only then length decides. Bite: a length-only order keeps
/// the base64 one.
#[test]
fn dedup_prefers_the_weakest_assumption_then_exact_semantics() {
    let set = shipped();
    let run = fixture_run(&set, &[1], 25);
    let base = finding::collect(&run, ORACLE).into_iter().next().expect("a finding");
    let mk = |payload: &str, assumption: &str, semantics: &str, seed: &str| {
        let mut f = base.clone();
        f.fingerprint = "ff".to_string();
        f.payload = payload.to_string();
        f.assumption = assumption.to_string();
        f.assumptions_seen = vec![assumption.to_string()];
        f.semantics = semantics.to_string();
        f.seed_id = seed.to_string();
        f
    };
    let out = finding::dedup(vec![
        mk("short", "app-decodes-base64", "exact", "b64"),
        mk("a much longer payload", "none", "exact", "plain"),
    ]);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].seed_id.as_str(), out[0].assumption.as_str()), ("plain", "none"));
    assert_eq!(out[0].assumptions_seen, ["none", "app-decodes-base64"]);

    let out = finding::dedup(vec![
        mk("a postgres exact payload, the longest", "postgres", "exact", "pg"),
        mk("my-attack-equivalent", "mysql", "attack-equivalent", "my-ae"),
        mk("my-exact-but-longer!!", "mysql", "exact", "my-ex"),
    ]);
    assert_eq!(out[0].seed_id, "my-ex", "same strength (mysql = postgres): exact first, then length");
    assert_eq!(out[0].assumptions_seen, ["mysql", "postgres"]);
    assert_eq!(finding::assumption_strength("app-decodes-percent"), 3);
    assert_eq!(finding::assumption_strength("bogus"), u8::MAX);
}
