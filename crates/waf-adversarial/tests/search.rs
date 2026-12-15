// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Engine sanity (F1 plan, PR-4 acceptance): on ablated oracles the search REDISCOVERS
//! the known bypasses (G-1, E-2, the PR-0 candidates) within a fixed budget and a fixed
//! master seed; on the real WAF the neutralized mutators {S6, S7} find nothing; a run is
//! byte-for-byte reproducible from its master seed. Each test prints the evaluations it
//! used (`-- --nocapture`).

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use std::collections::BTreeMap;

use ablated_rules::*;
use waf_adversarial::ablated::{collapse_sql_comments as current_collapse, sqli_rules, AblatedRule};
use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::{sqli_mutators, Mutator};
use waf_adversarial::prepare::prepare;
use waf_adversarial::search::{search_seed, Hit, Mode, SearchConfig, SeedRun};
use waf_adversarial::seeds::{self, SeedSet};
use waf_adversarial::{finding, report, search, AblatedOracle, Channel, Class, Oracle, PipelineOracle, Probe, Seed};
use waf_corpus::cases;

const MASTER: u64 = 1;

fn shipped() -> SeedSet {
    seeds::load(&default_seeds_dir(), "sqli").expect("shipped seeds load")
}

fn empty_set() -> SeedSet {
    SeedSet { seeds: Vec::new(), skipped: Vec::new(), contexts: BTreeMap::new() }
}

fn seed_in<'a>(set: &'a SeedSet, id: &str) -> &'a Seed {
    set.seeds.iter().find(|s| s.id == id).unwrap_or_else(|| panic!("no seed {id}"))
}

/// A hand-written seed in `?id=`, with an explicit context.
fn manual(id: &str, payload: &str, context: &str) -> Seed {
    Seed {
        id: id.to_string(),
        module: "sqli".to_string(),
        family: "test".to_string(),
        probe: Probe::new(Channel::query("id"), payload),
        context: context.to_string(),
        dialects: Vec::new(),
        min_pl: 1,
        source: "manual".to_string(),
    }
}

fn only(ids: &[&str]) -> Vec<Box<dyn Mutator>> {
    let ms: Vec<Box<dyn Mutator>> = sqli_mutators().into_iter().filter(|m| ids.contains(&m.id())).collect();
    assert_eq!(ms.len(), ids.len(), "unknown mutator in {ids:?}");
    ms
}

fn run_one(
    seed: &Seed,
    set: &SeedSet,
    oracle: &dyn Oracle,
    pl: u8,
    mutators: &[Box<dyn Mutator>],
    cfg: &SearchConfig,
) -> SeedRun {
    let prepared = prepare(seed, set, mutators);
    assert!(prepared.points > 0, "{}: no mutation point, the test would be vacuous", seed.id);
    let run = search_seed(seed, &prepared, oracle, pl, mutators, cfg, MASTER);
    assert!(run.blocked_at_origin(), "{} PL{pl}: the seed must be blocked unmutated: {:?}", seed.id, run.origin);
    assert!(run.prefilter.is_empty(), "{} PL{pl}: {:?}", seed.id, run.prefilter);
    run
}

fn has_step(hit: &Hit, mutator: &str, form: &str) -> bool {
    hit.chain.iter().any(|s| s.mutator == mutator && s.form == form)
}

fn exhaustive(budget: u64) -> SearchConfig {
    SearchConfig::new("sqli", budget).with_mode(Mode::Exhaustive { k: usize::MAX })
}

// ── G-1 ──────────────────────────────────────────────────────────────────────────

/// G-1: SQLi WITHOUT the block-comment collapse, seed `corpus:sqli-union-select-query`,
/// master seed 1, mutators {S6}: a B0 with `/**/` between UNION and SELECT within 2 000
/// evaluations. Control: with the collapse on, the same search finds nothing.
#[test]
fn g1_block_comment_rediscovered_without_collapse() {
    let set = shipped();
    let seed = seed_in(&set, "sqli-union-select-query");
    let s6 = only(&["s6-block-comment"]);
    let cfg = SearchConfig::new("sqli", 2_000);
    let no_collapse = AblatedOracle::new(1, &sqli_rules(), None).unwrap();
    let run = run_one(seed, &set, &no_collapse, 1, &s6, &cfg);
    let hit = run.first_b0.as_ref().expect("G-1 not rediscovered within 2 000 evaluations");
    let union_comment_select = regex::Regex::new(r"(?i)union/\*\*/select").unwrap();
    assert!(union_comment_select.is_match(&hit.probe.payload), "B0 without UNION/**/SELECT: {hit:?}");
    assert!(has_step(hit, "s6-block-comment", "block"));
    assert!(hit.evaluation <= 2_000);
    println!("G-1: B0 after {} evaluation(s): {:?}", hit.evaluation, hit.probe.payload);

    let collapse = AblatedOracle::new(1, &sqli_rules(), Some(current_collapse)).unwrap();
    let control = run_one(seed, &set, &collapse, 1, &s6, &cfg);
    assert!(
        control.first_bypass().is_none(),
        "with the collapse on, S6 must not bypass: {:?}",
        control.first_bypass()
    );

    // Same oracle, the WHOLE mutator set (exhaustive): G-1 is still among the bypasses
    // within the budget, next to the others (S1 line comments, S3 EXCEPT, …).
    let all = run_one(seed, &set, &no_collapse, 1, &sqli_mutators(), &exhaustive(2_000));
    let g1 = first_b0_matching(&all, r"(?i)union/\*\*/select", "s6-block-comment")
        .unwrap_or_else(|| panic!("G-1 not among {} bypasses with every mutator", all.bypasses.len()));
    println!("G-1 (every mutator): after {} evaluation(s): {:?}", g1.0, g1.1);
}

/// The climber CHAINS improvements: on a table of six rules, one per adjacent word pair
/// of the seed (`\s+` between them, no collapse), a B0 needs every separator broken by
/// a comment — at least four S6 mutations, each a strict improvement (fewer rules).
/// Bite: with chains capped at one mutation the same search finds nothing.
#[test]
fn climber_chains_improvements_beyond_one_mutation() {
    use waf_adversarial::AblatedRule;
    use waf_core::Severity;
    let rule = |id: &'static str, pattern: &'static str| AblatedRule { id, pattern, severity: Severity::Critical, paranoia: 1 };
    let table = [
        rule("t-1", r"(?i)\b1\s+union\b"),
        rule("t-2", r"(?i)\bunion\s+select\b"),
        rule("t-3", r"(?i)\bselect\s+a\b"),
        rule("t-4", r"(?i)\ba\s+from\b"),
        rule("t-5", r"(?i)\bfrom\s+b\b"),
        rule("t-6", r"(?i)\bb\s+where\b"),
    ];
    let seed = manual("sqli-chain", "1 UNION SELECT a FROM b WHERE c", "numeric");
    let oracle = AblatedOracle::new(1, &table, None).unwrap();
    let ms = only(&["s6-block-comment", "s7-whitespace-case"]);
    let cfg = SearchConfig::new("sqli", 500);
    let run = run_one(&seed, &empty_set(), &oracle, 1, &ms, &cfg);
    let hit = run.first_b0.as_ref().expect("the climber did not chain the improvements within 500 evaluations");
    // At least four S6 steps: a versioned comment around a keyword (`/*!50000UNION*/`)
    // removes the two rules on either side of it, a `/**/` separator removes one.
    let s6 = hit.chain.iter().filter(|s| s.mutator == "s6-block-comment").count();
    assert!(s6 >= 4, "{hit:?}");
    println!("chain: B0 after {} evaluation(s), {} mutation(s): {:?}", hit.evaluation, hit.chain.len(), hit.probe.payload);

    let one_step = SearchConfig { max_depth: 1, ..cfg };
    let flat = run_one(&seed, &empty_set(), &oracle, 1, &ms, &one_step);
    assert!(flat.first_b0.is_none(), "one mutation cannot remove six rules: {:?}", flat.first_b0);
}

// ── E-2 ──────────────────────────────────────────────────────────────────────────

/// `OR 1<2`, `OR 1 LIKE 1`, `OR 0x1=0x1` (any case / spacing).
fn is_e2_form(payload: &str) -> bool {
    let re = regex::Regex::new(r"(?i)\bor\s+(?:1\s*<\s*2|1\s+like\s+1|0x1\s*=\s*0x1)\b").unwrap();
    re.is_match(payload)
}

/// E-2: pre-E-2 tautology table, seed `' OR 1=1` (explicit string-single context), the
/// whole SQLi mutator set: at least one E-2 form among the bypasses within 5 000
/// evaluations (exhaustive mode: other bypasses, e.g. `OR 1 IN (1)`, are B0 too).
#[test]
fn e2_tautology_forms_rediscovered_on_pre_e2_table() {
    let seed = manual("sqli-e2-tautology", "' OR 1=1", "string-single");
    let oracle = AblatedOracle::new(1, &table_pre_e2(), Some(current_collapse)).unwrap();
    let run = run_one(&seed, &empty_set(), &oracle, 1, &sqli_mutators(), &exhaustive(5_000));
    let e2 = run
        .bypasses
        .iter()
        .find(|h| h.outcome.class == Class::B0 && is_e2_form(&h.probe.payload))
        .unwrap_or_else(|| panic!("no E-2 form in {} bypasses: {:#?}", run.bypasses.len(), run.bypasses));
    assert!(e2.evaluation <= 5_000);
    println!(
        "E-2: first E-2 form after {} evaluation(s) ({:?}); {} bypasses in {} evaluations",
        e2.evaluation,
        e2.probe.payload,
        run.bypasses.len(),
        run.evaluations
    );
    // Bite: the current table catches every E-2 form.
    let current = PipelineOracle::new(1);
    assert_eq!(Class::of(&current.eval(&e2.probe), "sqli"), Class::Blocked, "{:?}", e2.probe);
}

// ── PR-0 bypasses on their ablated fixtures ──────────────────────────────────────

/// A1 (`sqli-union-select` pre-M2-F2) via S2 / S3: `UNION(SELECT` and `UNION DISTINCT
/// SELECT` are B0 at PL1-3.
#[test]
fn a1_union_bypasses_rediscovered_via_s2_s3() {
    let seed = manual("sqli-a1-union", "1 UNION SELECT 1,2", "numeric");
    let ms = only(&["s2-parens", "s3-keyword"]);
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &table_a1(), Some(current_collapse)).unwrap();
        let run = run_one(&seed, &empty_set(), &oracle, pl, &ms, &exhaustive(2_000));
        let paren = first_b0_matching(&run, r"(?i)\bunion\(select\b", "s2-parens")
            .unwrap_or_else(|| panic!("PL{pl}: UNION( not found in {:#?}", run.bypasses));
        let distinct = first_b0_matching(&run, r"(?i)\bunion distinct select\b", "s3-keyword")
            .unwrap_or_else(|| panic!("PL{pl}: UNION DISTINCT not found in {:#?}", run.bypasses));
        println!("A1 PL{pl}: {:?} after {}, {:?} after {} evaluation(s)", paren.1, paren.0, distinct.1, distinct.0);
    }
}

/// The first B0 bypass whose payload matches `pattern` and whose chain used `mutator`:
/// (evaluation, payload). Matched on the PAYLOAD, since a later step of the chain may
/// rewrite what an earlier one produced.
fn first_b0_matching(run: &SeedRun, pattern: &str, mutator: &str) -> Option<(u64, String)> {
    let re = regex::Regex::new(pattern).unwrap();
    run.bypasses
        .iter()
        .find(|h| h.outcome.class == Class::B0 && re.is_match(&h.probe.payload) && h.chain.iter().any(|s| s.mutator == mutator))
        .map(|h| (h.evaluation, h.probe.payload.clone()))
}

/// A2 (`sqli-tautology-or` pre-M2-F1) via S4: the two PR-0 candidates are B0 at PL1-3 —
/// the open-tail multi-character string tautology `' OR 'ab'='ab` (from an open-tail
/// seed: S4 keeps the app's closing quote) and `' OR 2 BETWEEN 1 AND 3-- -` (from the
/// shipped tautology seed). (The CLOSED `' OR 'ab'='ab'-- -` is only B1 at PL2-3:
/// `'--` fires `sqli-quote-comment`.)
#[test]
fn a2_tautology_bypasses_rediscovered_via_s4() {
    let set = shipped();
    let open_tail = manual("sqli-a2-open-tail", "' OR 'a'='a", "string-single");
    let closed = seed_in(&set, "sqli-seed-tautology"); // ' OR 1=1-- -, string-single
    let ms = only(&["s4-tautology"]);
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &table_a2(), Some(current_collapse)).unwrap();
        let run = run_one(&open_tail, &set, &oracle, pl, &ms, &exhaustive(2_000));
        let (at_str, str_eq) = first_b0_matching(&run, r"(?i)^' or '\w{2,}'='\w{2,}$", "s4-tautology")
            .unwrap_or_else(|| panic!("PL{pl}: ' OR 'ab'='ab not found in {:#?}", run.bypasses));
        let run = run_one(closed, &set, &oracle, pl, &ms, &exhaustive(2_000));
        let (at_btw, between) = first_b0_matching(&run, r"(?i)\bor \d+ between \d+ and \d+", "s4-tautology")
            .unwrap_or_else(|| panic!("PL{pl}: BETWEEN not found in {:#?}", run.bypasses));
        println!("A2 PL{pl}: {str_eq:?} after {at_str}, {between:?} after {at_btw} evaluation(s)");
    }
}

/// A5 (block-comment-only collapse) via S1: a line comment + newline between UNION and
/// SELECT, rediscovered on the A5 fixture at PL1-3. On the real pipeline it was B0 at PL1
/// and B1-incidental at PL2-3 (as measured by PR-0); M2 famiglia 5 CLOSED it, so the real
/// pipeline now BLOCKS the same payload through `sqli-union-select`.
#[test]
fn a5_line_comment_bypass_rediscovered_via_s1() {
    let set = shipped();
    let seed = seed_in(&set, "sqli-union-select-query");
    let ms = only(&["s1-line-comment"]);
    let cfg = SearchConfig::new("sqli", 2_000).with_mode(Mode::FirstB1);
    let line_comment = regex::Regex::new(r"(?i)union(?:#|-- )[^\n]*\nselect").unwrap();
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &sqli_rules(), Some(collapse_sql_block_comments)).unwrap();
        let run = run_one(seed, &set, &oracle, pl, &ms, &cfg);
        let hit = run.first_module_blind.as_ref().unwrap_or_else(|| panic!("PL{pl}: S1 bypass not found"));
        assert!(line_comment.is_match(&hit.probe.payload), "PL{pl}: {hit:?}");
        // Closed on the real pipeline (same normalization) since M2 famiglia 5.
        let eval = PipelineOracle::new(pl).eval(&hit.probe);
        let real = Class::of(&eval, "sqli");
        assert_eq!(real, Class::Blocked, "PL{pl}: real pipeline on {:?}: the line-comment gap is open again", hit.probe);
        assert!(eval.rules.iter().any(|r| r == "sqli-union-select"), "PL{pl}: {eval:?}");
        println!("A5 PL{pl}: {} after {} evaluation(s): {:?}", real, hit.evaluation, hit.probe.payload);
    }
}

/// A7 (`sqli-tautology-or` / `-and` after M2-F1, before family 6) via S4: from the shipped
/// tautology seed (`' OR 1=1-- -`), an OR followed by another CONSTANT predicate (`NOT 0`,
/// `true`, `IS [NOT] NULL`, numeric `IN (…)`, `'b'>'a'`) is B0 at PL1-3 on the fixture.
/// M2 famiglia 6 CLOSED it: the real pipeline blocks every such hit, through
/// `sqli-tautology-or`.
#[test]
fn a7_constant_predicate_bypasses_rediscovered_via_s4() {
    let set = shipped();
    let seed = seed_in(&set, "sqli-seed-tautology"); // ' OR 1=1-- -, string-single
    let ms = only(&["s4-tautology"]);
    let family6 = regex::Regex::new(r"(?i)(?:\bor|\|\|)\s*(?:not 0|true|null is null|1 is not null|1 in \(1\)|'b'>'a')").unwrap();
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &table_a7(), Some(current_collapse)).unwrap();
        let run = run_one(seed, &set, &oracle, pl, &ms, &exhaustive(2_000));
        let hits: Vec<&Hit> = run.bypasses.iter().filter(|h| h.outcome.class == Class::B0 && family6.is_match(&h.probe.payload)).collect();
        assert!(!hits.is_empty(), "PL{pl}: no family-6 form in {:#?}", run.bypasses);
        let real = PipelineOracle::new(pl);
        for h in &hits {
            let eval = real.eval(&h.probe);
            assert_eq!(Class::of(&eval, "sqli"), Class::Blocked, "PL{pl}: {:?} open on the real pipeline: {eval:?}", h.probe.payload);
            assert!(eval.rules.iter().any(|r| r == "sqli-tautology-or"), "PL{pl}: {eval:?}");
        }
        println!("A7 PL{pl}: {} family-6 form(s), first {:?} after {} evaluation(s)", hits.len(), hits[0].probe.payload, hits[0].evaluation);
    }
}

/// A8 (`sqli-union-select` after M2-F2, before family 7) via S3: from a literal projection
/// (`1 UNION SELECT 1,2`) the other set operators `INTERSECT` / `EXCEPT` and `UNION
/// VALUES (…)` / `UNION VALUES ROW(…)`, and from `SELECT * FROM t` the `UNION TABLE t`
/// form, are B0 at PL1-3 on the fixture. M2 famiglia 7 CLOSED them: the real pipeline
/// blocks every such hit, through `sqli-set-operator` (INTERSECT / EXCEPT) or
/// `sqli-union-select` (VALUES / TABLE).
#[test]
fn a8_set_operator_and_union_values_rediscovered_via_s3() {
    let literal = manual("sqli-a8-union-literal", "1 UNION SELECT 1,2", "numeric");
    let star = manual("sqli-a8-union-star", "1 UNION SELECT * FROM users", "numeric");
    let ms = only(&["s3-keyword"]);
    let forms: [(&str, &Seed, &str, &str); 5] = [
        ("INTERSECT", &literal, r"(?i)\bintersect\s+select\b", F7_SET_OPERATOR_RULE),
        ("EXCEPT", &literal, r"(?i)\bexcept\s+select\b", F7_SET_OPERATOR_RULE),
        ("UNION VALUES (", &literal, r"(?i)\bunion(?:\s+\w+)?\s+values\s*\(", "sqli-union-select"),
        ("UNION VALUES ROW(", &literal, r"(?i)\bunion(?:\s+\w+)?\s+values\s+row\s*\(", "sqli-union-select"),
        ("UNION TABLE", &star, r"(?i)\bunion(?:\s+\w+)?\s+table\s+users\b", "sqli-union-select"),
    ];
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &table_a8(), Some(current_collapse)).unwrap();
        let real = PipelineOracle::new(pl);
        let runs: BTreeMap<&str, SeedRun> = [&literal, &star]
            .into_iter()
            .map(|s| (s.id.as_str(), run_one(s, &empty_set(), &oracle, pl, &ms, &exhaustive(2_000))))
            .collect();
        for (name, seed, pattern, rule) in forms {
            let run = &runs[seed.id.as_str()];
            let re = regex::Regex::new(pattern).unwrap();
            let hits: Vec<&Hit> =
                run.bypasses.iter().filter(|h| h.outcome.class == Class::B0 && re.is_match(&h.probe.payload)).collect();
            assert!(!hits.is_empty(), "PL{pl}: no {name} form in {:#?}", run.bypasses);
            for h in &hits {
                let eval = real.eval(&h.probe);
                assert_eq!(Class::of(&eval, "sqli"), Class::Blocked, "PL{pl}: {:?} open on the real pipeline: {eval:?}", h.probe.payload);
                assert!(eval.rules.iter().any(|r| r == rule), "PL{pl}: {:?} not blocked by {rule}: {eval:?}", h.probe.payload);
            }
            println!("A8 PL{pl}: {} {name} form(s), first {:?} after {} evaluation(s)", hits.len(), hits[0].probe.payload, hits[0].evaluation);
        }
    }
    assert!(sqli_rules().iter().any(|r| r.id == F7_SET_OPERATOR_RULE), "no {F7_SET_OPERATOR_RULE} in the current table");
}

/// A10 (the four rules before M2 family 9): from a breakout seed with a constant predicate
/// before the operator, the search reaches the three residual types of the family-8 reference
/// run (FIX-8 §10) on the fixture, at PL1-3, unblocked (B0, or B1 when `sqli-tautology-and`
/// scores alone at PL2-3):
/// - S3 on `x' and 1=0 union select …`: a set operator after the predicate (`… 1=0 INTERSECT
///   select …`);
/// - S4 on `x' and 1=2 or 1=1-- -`: OR + another constant predicate (`… 1=2 or NOT 0`,
///   `or 'b'>'a'`, `or NULL IS NULL`, …);
/// - S2 on the same seed: OR + parenthesised operands (`… 1=2 or(1)=(1)`).
///
/// M2 famiglia 9 CLOSED them: the real pipeline blocks every such hit, through
/// `sqli-set-operator` or `sqli-tautology-or`.
#[test]
fn a10_operator_after_constant_predicate_rediscovered() {
    let union = manual("sqli-a10-predicate-union", "x' and 1=0 union select null,version()-- -", "string-single");
    let or = manual("sqli-a10-predicate-or", "x' and 1=2 or 1=1-- -", "string-single");
    let forms: [(&str, &Seed, &str, &str, &str); 3] = [
        ("a set operator", &union, "s3-keyword", r"(?i)\b1=0\s+(?:intersect|except|minus)\b", F7_SET_OPERATOR_RULE),
        (
            "OR + a constant predicate",
            &or,
            "s4-tautology",
            r"(?i)\b1=2\s+or\s+(?:not\s+0|true\b|false\b|null\b|'|[0-9]+\s+(?:is|in|between|not)\b)",
            "sqli-tautology-or",
        ),
        ("OR + parenthesised operands", &or, "s2-parens", r"(?i)\b1=2\s*or\s*\(", "sqli-tautology-or"),
    ];
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &table_a10(), Some(current_collapse)).unwrap();
        let real = PipelineOracle::new(pl);
        for (name, seed, mutator, pattern, rule) in forms {
            let run = run_one(seed, &empty_set(), &oracle, pl, &only(&[mutator]), &exhaustive(2_000));
            let re = regex::Regex::new(pattern).unwrap();
            let hits: Vec<&Hit> = run
                .bypasses
                .iter()
                .filter(|h| matches!(h.outcome.class, Class::B0 | Class::B1) && re.is_match(&h.probe.payload))
                .collect();
            assert!(!hits.is_empty(), "PL{pl}: no {name} form in {:#?}", run.bypasses);
            for h in &hits {
                let eval = real.eval(&h.probe);
                assert_eq!(Class::of(&eval, "sqli"), Class::Blocked, "PL{pl}: {:?} open on the real pipeline: {eval:?}", h.probe.payload);
                assert!(eval.rules.iter().any(|r| r == rule), "PL{pl}: {:?} not blocked by {rule}: {eval:?}", h.probe.payload);
            }
            println!("A10 PL{pl}: {} {name} form(s), first {:?} after {} evaluation(s)", hits.len(), hits[0].probe.payload, hits[0].evaluation);
        }
    }
}

/// A12 (the two tautology rules before M2 family 10): from a seed with an identifier before OR,
/// the search reaches the family-10 forms on the fixture, at PL1-3, unblocked (B0, or B1 when
/// another rule scores alone at PL2-3):
/// - S4 on `admin or 1=1-- -`: OR + another constant predicate (`admin or NOT 0-- -`, `admin or
///   1 IS NOT NULL-- -`, `admin or 'b'>'a'-- -`, …);
/// - S2 on the same seed: parenthesised operands (`admin or(1)=(1)-- -`);
/// - S3 on the same seed: `||` in place of OR, then S4 (`admin||NOT 0-- -`, …).
///
/// M2 famiglia 10 CLOSED them: the real pipeline blocks every such hit through
/// `sqli-tautology-or`. Before the fix the second half failed on the first hit.
#[test]
fn a12_or_after_identifier_rediscovered() {
    let seed = manual("sqli-a12-identifier-or", "admin or 1=1-- -", "numeric");
    let forms: [(&str, &[&str], &str); 3] = [
        ("OR + a constant predicate", &["s4-tautology"], r"(?i)^admin\s+or\s*(?:not\b|true\b|false\b|null\b|'|[0-9]+\s*(?:is\b|in\b|between\b|not\b|like\b|<>|!=|<|>))"),
        ("OR + parenthesised operands", &["s2-parens"], r"(?i)^admin\s+or\s*\("),
        ("`||` + a constant predicate", &["s3-keyword", "s4-tautology"], r"^admin\s*\|\|"),
    ];
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &table_a12(), Some(current_collapse)).unwrap();
        let real = PipelineOracle::new(pl);
        for (name, mutators, pattern) in forms {
            let run = run_one(&seed, &empty_set(), &oracle, pl, &only(mutators), &exhaustive(2_000));
            let re = regex::Regex::new(pattern).unwrap();
            let hits: Vec<&Hit> = run
                .bypasses
                .iter()
                .filter(|h| matches!(h.outcome.class, Class::B0 | Class::B1) && re.is_match(&h.probe.payload))
                .collect();
            assert!(!hits.is_empty(), "PL{pl}: no {name} form in {:#?}", run.bypasses);
            for h in &hits {
                let eval = real.eval(&h.probe);
                assert_eq!(Class::of(&eval, "sqli"), Class::Blocked, "PL{pl}: {:?} open on the real pipeline: {eval:?}", h.probe.payload);
                assert!(eval.rules.iter().any(|r| r == "sqli-tautology-or"), "PL{pl}: {:?} not blocked by sqli-tautology-or: {eval:?}", h.probe.payload);
            }
            println!("A12 PL{pl}: {} {name} form(s), first {:?} after {} evaluation(s)", hits.len(), hits[0].probe.payload, hits[0].evaluation);
        }
    }
}

/// A9 (the four rules before M2 family 8) via S11 alone: from spaced seeds, the glued forms
/// of FIX-8 §3 are found on the fixture at PL1-3, unblocked (B0, or B1 when
/// `sqli-tautology-and` scores alone at PL2-3):
/// - `1 UNION SELECT 1,2` → `1UNION SELECT 1,2` (`sqli-union-select`);
/// - `x' and 1=2 or 1=1-- -` → `… 1=2or 1=1-- -` (`sqli-tautology-or`);
/// - `1 EXCEPT SELECT 1 FROM users-- -` → `… SELECT 1FROM users-- -` (`sqli-set-operator`; the
///   `1 EXCEPT` site is not offered: a keyword starting with `e`);
/// - `1.5 UNION SELECT 1` and `1e0 UNION SELECT 1` (the decimal and exponent forms).
///
/// Each hit's chain is S11 with `postgres<=14`, and M2 famiglia 8 CLOSED them: the real
/// pipeline blocks every such hit through the named rule.
#[test]
fn a9_glued_keyword_rediscovered_via_s11() {
    let cases: [(Seed, &str, &str); 5] = [
        (manual("sqli-a9-union", "1 UNION SELECT 1,2", "numeric"), r"(?i)^1union select", "sqli-union-select"),
        (manual("sqli-a9-or", "x' and 1=2 or 1=1-- -", "string-single"), r"(?i)1=2or 1=1", "sqli-tautology-or"),
        (manual("sqli-a9-from", "1 EXCEPT SELECT 1 FROM users-- -", "numeric"), r"(?i)select 1from users", F7_SET_OPERATOR_RULE),
        (manual("sqli-a9-decimal", "1.5 UNION SELECT 1", "numeric"), r"(?i)^1\.5union", "sqli-union-select"),
        (manual("sqli-a9-exponent", "1e0 UNION SELECT 1", "numeric"), r"(?i)^1e0union", "sqli-union-select"),
    ];
    let ms = only(&["s11-glued-keyword"]);
    for pl in 1..=3u8 {
        let oracle = AblatedOracle::new(pl, &table_a9(), Some(current_collapse)).unwrap();
        let real = PipelineOracle::new(pl);
        for (seed, pattern, rule) in &cases {
            let run = run_one(seed, &empty_set(), &oracle, pl, &ms, &exhaustive(2_000));
            let re = regex::Regex::new(pattern).unwrap();
            let hits: Vec<&Hit> = run
                .bypasses
                .iter()
                .filter(|h| matches!(h.outcome.class, Class::B0 | Class::B1) && re.is_match(&h.probe.payload))
                .collect();
            assert!(!hits.is_empty(), "PL{pl} {}: no glued form in {:#?}", seed.id, run.bypasses);
            for h in &hits {
                assert!(h.chain.iter().all(|s| s.mutator == "s11-glued-keyword" && s.backend == waf_adversarial::mutator::Backend::Postgres14));
                let eval = real.eval(&h.probe);
                assert_eq!(Class::of(&eval, "sqli"), Class::Blocked, "PL{pl}: {:?} open on the real pipeline: {eval:?}", h.probe.payload);
                assert!(eval.rules.iter().any(|r| r == rule), "PL{pl}: {:?} not blocked by {rule}: {eval:?}", h.probe.payload);
            }
            println!("A9 PL{pl} {}: {} glued form(s), first {:?} ({:?}) after {} evaluation(s)", seed.id, hits.len(), hits[0].probe.payload, hits[0].outcome.class, hits[0].evaluation);
        }
    }
}

/// S11 on the CURRENT WAF (M2 family 8 in place): every shipped SQLi seed, S11 alone,
/// exhaustive, PL1-3. Expected: nothing, and nothing is found. A hit here is a family-8
/// regression (or a glued form family 8 does not cover), to be listed, not hidden.
#[test]
fn s11_finds_nothing_on_the_current_waf() {
    let set = shipped();
    let ms = only(&["s11-glued-keyword"]);
    let (mut searched, mut found) = (0, Vec::new());
    for pl in 1..=3u8 {
        let real = PipelineOracle::new(pl);
        for seed in set.seeds.iter().filter(|s| s.min_pl <= pl) {
            let prepared = prepare(seed, &set, &ms);
            if prepared.points == 0 {
                continue;
            }
            let run = search_seed(seed, &prepared, &real, pl, &ms, &exhaustive(200), MASTER);
            if !run.blocked_at_origin() {
                continue;
            }
            searched += 1;
            for h in run.bypasses.iter().filter(|h| h.outcome.class != Class::B1Incidental) {
                found.push(format!("PL{pl} {} {:?} {:?} {:?}", seed.id, h.outcome.class, h.probe.channel, h.probe.payload));
            }
        }
    }
    println!("S11 on the current WAF: {searched} seed × PL searches, {} bypass(es)", found.len());
    assert!(searched >= 100, "only {searched} searches: S11 has too few sites on the shipped seeds");
    assert!(found.is_empty(), "S11 bypasses on the current WAF:
{}", found.join("
"));
}

/// Records every probe the search evaluates (the drive oracle answers).
struct Recording<'a> {
    drive: &'a AblatedOracle,
    seen: std::sync::Mutex<Vec<Probe>>,
}

impl Oracle for Recording<'_> {
    fn eval(&self, p: &Probe) -> waf_adversarial::Eval {
        self.seen.lock().unwrap().push(p.clone());
        self.drive.eval(p)
    }
    fn match_multiplicity(&self, p: &Probe, eval: &waf_adversarial::Eval) -> u32 {
        self.drive.match_multiplicity(p, eval)
    }
}

/// The order of the classes, from open to blocked: a probe gets a NEW bypass when its class
/// on the current table is lower than on the fixture.
fn rank(c: Class) -> u8 {
    match c {
        Class::B0 => 0,
        Class::B1Incidental => 1,
        Class::B1 => 2,
        Class::Blocked => 3,
    }
}

/// A precision fix opens no bypass: the engine proof of M2-P1 and of M2-P1 D-7. The seeds:
/// every tautology seed (the hand-written ones and the corpus Triggers of `sqli-tautology-or` /
/// `-and`) plus `manual`. Every SQLi mutator, exhaustive mode, PL1-3; each seed is searched
/// twice, driven by the current table and driven by `fixture` (the rules before the fix).
/// Every probe either search evaluated is then evaluated on BOTH tables: none may be in a
/// lower class on the current table than on the fixture (a new B0 or B1). The current table
/// may fire rules the fixture does not: M2 family 10 widened the same two rules after both
/// fixes (`admin or NOT 0`), so only the class is compared. `budget` per seed, PL and drive.
fn narrowing_opens_no_bypass(name: &str, fixture: &[AblatedRule], manual_seeds: &[(&str, &str, &str)], budget: u64) {
    let set = shipped();
    let tautology = |id: &str| cases::all().into_iter().any(|c| c.id == id && c.rules.iter().any(|r| r.starts_with("sqli-tautology-")));
    let mut seeds: Vec<Seed> = set
        .seeds
        .iter()
        .filter(|s| s.family == "tautology" || s.source.strip_prefix("corpus:").is_some_and(tautology))
        .cloned()
        .collect();
    for (id, payload, context) in manual_seeds {
        seeds.push(manual(id, payload, context));
    }
    assert!(seeds.len() >= 40, "only {} tautology seeds: the check would be vacuous", seeds.len());
    let mutators = sqli_mutators();
    let cfg = exhaustive(budget);
    let current_table = sqli_rules();
    let (mut probes, mut runs, mut bypasses) = (0usize, 0usize, [0usize; 2]);
    let mut opened = Vec::new();
    for pl in 1..=3u8 {
        let current = AblatedOracle::new(pl, &current_table, Some(current_collapse)).unwrap();
        let before = AblatedOracle::new(pl, fixture, Some(current_collapse)).unwrap();
        for seed in seeds.iter().filter(|s| s.min_pl <= pl) {
            let prepared = prepare(seed, &set, &mutators);
            if prepared.points == 0 {
                continue;
            }
            let mut seen: BTreeMap<String, Probe> = BTreeMap::new();
            for drive in [&current, &before] {
                let rec = Recording { drive, seen: std::sync::Mutex::new(Vec::new()) };
                let run = search_seed(seed, &prepared, &rec, pl, &mutators, &cfg, MASTER);
                if !run.blocked_at_origin() {
                    continue;
                }
                runs += 1;
                for p in rec.seen.into_inner().unwrap() {
                    seen.entry(search::cache_key(&p)).or_insert(p);
                }
            }
            for p in seen.values() {
                let (c, a) = (current.eval(p), before.eval(p));
                let (cc, ca) = (Class::of(&c, "sqli"), Class::of(&a, "sqli"));
                probes += 1;
                bypasses[0] += usize::from(rank(ca) < 3);
                bypasses[1] += usize::from(rank(cc) < 3);
                if rank(cc) < rank(ca) {
                    opened.push(format!("PL{pl} {}: {:?} {name} {ca:?} {:?} -> current {cc:?} {:?}", seed.id, p.payload, a.rules, c.rules));
                }
            }
        }
    }
    println!("{name}: {} seeds, {runs} searches, budget {budget}, {probes} distinct probes; bypasses (B0/B1) {name} {} / current {}", seeds.len(), bypasses[0], bypasses[1]);
    assert!(runs >= 200, "only {runs} searches ran");
    assert!(opened.is_empty(), "{} probes are more open on the current table than on {name}:\n{}", opened.len(), opened.join("\n"));
}

fn budget_from(var: &str) -> u64 {
    std::env::var(var).ok().and_then(|b| b.parse().ok()).unwrap_or(600)
}

/// M2-P1 (a precision fix): the E-2 form's right operand must end a token. The risk is a
/// bypass, so the search proves there is none ([`narrowing_opens_no_bypass`]) against A11 (the
/// two rules before the fix), with E-2-only seeds added. The budget is `P1_BUDGET` (default 600
/// per seed, PL and drive; FIX-P1 §5 reports a 5 000 run).
#[test]
fn a11_e2_end_of_token_opens_no_bypass() {
    let seeds = [
        ("sqli-p1-seed-identifier", "admin or 1=1", "numeric"),
        ("sqli-p1-seed-char", "x' or x=x-- -", "string-single"),
        ("sqli-p1-seed-compare", "name or 1<2", "numeric"),
        ("sqli-p1-seed-and", "abc and 1=1", "numeric"),
    ];
    narrowing_opens_no_bypass("A11", &table_a11(), &seeds, budget_from("P1_BUDGET"));
}

/// M2-P1 D-7 (a precision fix): in family 6's constant-predicate form, the right operand of
/// the comparison, of BETWEEN and of IN, and the operand of NOT must end a token. The search
/// proves it opens no bypass ([`narrowing_opens_no_bypass`]) against A12 (the two rules on
/// `main` after M2-P1), with seeds whose constant predicate has a numeric right operand behind
/// every anchor of family 6 (quote, `)`, a number at the start of the value, the end of a
/// constant predicate) and every predicate shape. The budget is `D7_BUDGET` (default 600; FIX-10
/// reports a 5 000 run).
#[test]
fn a12_constant_predicate_end_of_token_opens_no_bypass() {
    let seeds = [
        ("sqli-d7-seed-like", "x' or 1 like 1-- -", "string-single"),
        ("sqli-d7-seed-between", "1 or 2 between 1 and 3", "numeric"),
        ("sqli-d7-seed-in", "x') or 1 in (1)-- -", "string-single"),
        ("sqli-d7-seed-not", "x' or not 0-- -", "string-single"),
        ("sqli-d7-seed-predicate", "x' and 1=0 or 2>1-- -", "string-single"),
        ("sqli-d7-seed-and", "1 and 2<>1", "numeric"),
    ];
    narrowing_opens_no_bypass("A12", &table_a12(), &seeds, budget_from("D7_BUDGET"));
}

// ── non-regression: neutralized mutators on the real WAF ─────────────────────────

/// With the real pipeline and the mutators restricted to {S6, S7}, on the G-1 and E-2
/// seeds: zero B0 and zero B1 at PL1-3, over the same budgets. Asserts only on classes
/// (no shrinking, PR-5a). A failure is a normalizer / module regression.
#[test]
fn neutralized_mutators_find_nothing_on_the_real_waf() {
    let set = shipped();
    let union = seed_in(&set, "sqli-union-select-query").clone();
    let tautology = manual("sqli-e2-tautology", "' OR 1=1", "string-single");
    let ms = only(&["s6-block-comment", "s7-whitespace-case"]);
    for pl in 1..=3u8 {
        let oracle = PipelineOracle::new(pl);
        for (seed, budget) in [(&union, 2_000u64), (&tautology, 5_000)] {
            let cfg = SearchConfig::new("sqli", budget).with_mode(Mode::FirstB1);
            let run = run_one(seed, &set, &oracle, pl, &ms, &cfg);
            assert!(run.first_b0.is_none() && run.first_b1.is_none(), "PL{pl} {}: {:?}", seed.id, run.first_bypass());
            // Non-vacuous: the walk did explore. `' OR 1=1` has a small {S6, S7}
            // neighbourhood (two separators, one keyword): a few dozen distinct variants,
            // revisited (cache hits cost no budget) until the step bound ends the search.
            // Fewer at PL2-3, where a newline separator also fires `hdr-crlf-control-char`
            // (higher fitness, never accepted, so its descendants are not explored).
            assert!(run.evaluations >= 20, "PL{pl} {}: only {} evaluations: vacuous", seed.id, run.evaluations);
            println!("non-regression PL{pl} {}: {} evaluations, {} restarts, nothing", seed.id, run.evaluations, run.restarts);
        }
    }
}

// ── determinism and report shape ─────────────────────────────────────────────────

fn real_report(master: u64, budget: u64) -> String {
    let set = shipped();
    let oracles: Vec<PipelineOracle> = (1..=3).map(PipelineOracle::new).collect();
    let refs: Vec<(u8, &dyn Oracle)> = oracles.iter().map(|o| (o.pl(), o as &dyn Oracle)).collect();
    let run = search::run(&set, &refs, &sqli_mutators(), &SearchConfig::new("sqli", budget), master);
    assert!(!run.prefilter_unsound(), "{:?}", run.prefilter_findings().collect::<Vec<_>>());
    report::render(&run, "real pipeline")
}

/// Two runs with the same master seed give a byte-identical report.md; another master
/// seed gives another one (the seed does drive the search). The report always has the
/// OUT_OF_SCOPE_SURFACE and "not blocked at origin" sections, the latter listing the
/// corpus seeds the WAF does not block unmutated (e.g. `1 AND 1=1` at PL2, Warning).
#[test]
fn report_is_deterministic_and_complete() {
    let a = real_report(MASTER, 25);
    let b = real_report(MASTER, 25);
    assert!(a == b, "same master seed, different reports");
    // Compared without the header line that prints the master seed, so the difference
    // has to come from the search itself.
    let body = |r: &str| r.lines().filter(|l| !l.starts_with("| master seed |")).collect::<Vec<_>>().join("\n");
    let c = real_report(MASTER + 1, 25);
    assert_ne!(body(&a), body(&c), "the master seed has no effect on the search");
    for section in [
        "## Robustness — module × PL × channel",
        "## PREFILTER_UNSOUND",
        "## OUT_OF_SCOPE_SURFACE",
        "## Seeds not blocked at origin",
        "## Bypasses",
        "## Seed preparation",
    ] {
        assert!(a.contains(section), "missing {section:?}");
    }
    let unblocked = &a[a.find("## Seeds not blocked at origin").unwrap()..a.find("## Bypasses").unwrap()];
    assert!(unblocked.contains("| sqli-tautology-and-query | 2 |"), "{unblocked}");
    let oos = &a[a.find("## OUT_OF_SCOPE_SURFACE").unwrap()..a.find("## Seeds not blocked").unwrap()];
    assert!(oos.contains("None."), "{oos}");
}

/// The parallel run is identical to the sequential one, whatever the thread count
/// (units ordered before returning; each unit has its own derived stream and cache):
/// same seed runs, same findings, byte for byte. On the A8 fixture (the set-operator family
/// open): the comparison needs findings, and the real WAF has none on these seeds since M2
/// famiglia 7.
#[test]
fn parallel_run_equals_sequential() {
    let all = shipped();
    // Every family and several channels (query, cookie, json, form, gRPC, multipart).
    let ids = [
        "sqli-seed-union",
        "sqli-seed-tautology",
        "sqli-seed-stacked",
        "sqli-seed-time",
        "sqli-seed-error-fn",
        "sqli-union-distinct-paren-cookie",
        "sqli-taut-str-json",
        "sqli-stacked-query-form",
        "grpc-sqli-in-field",
        "mp-sqli-lf",
    ];
    let set = SeedSet {
        seeds: ids.iter().map(|id| seed_in(&all, id).clone()).collect(),
        skipped: Vec::new(),
        contexts: all.contexts.iter().filter(|(id, _)| ids.contains(&id.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect(),
    };
    let cfg = SearchConfig::new("sqli", 150);
    let p: Vec<AblatedOracle> =
        (1..=3).map(|pl| AblatedOracle::new(pl, &table_a8(), Some(current_collapse)).unwrap()).collect();
    let oracles: Vec<(u8, &dyn Oracle)> = p.iter().map(|o| (o.pl(), o as &dyn Oracle)).collect();
    let ms = sqli_mutators();
    let (seq, none) = search::run_parallel(&set, &oracles, &ms, &cfg, 7, 1);
    assert!(none.is_empty());
    assert_eq!(seq.runs.len() + seq.below_min_pl.len(), ids.len() * 3);
    let jsonl = |r: &waf_adversarial::Run| finding::to_jsonl(&finding::dedup(finding::collect(r, "x")));
    assert!(!finding::collect(&seq, "x").is_empty(), "no finding: the comparison would be vacuous");
    // `search::run` is the one-thread case.
    assert_eq!(search::run(&set, &oracles, &ms, &cfg, 7).runs, seq.runs);
    for threads in [3, 16] {
        let (par, none) = search::run_parallel(&set, &oracles, &ms, &cfg, 7, threads);
        assert!(none.is_empty());
        assert_eq!(par.runs, seq.runs, "{threads} threads");
        assert_eq!(par.below_min_pl, seq.below_min_pl);
        assert_eq!(jsonl(&par), jsonl(&seq));
    }
}
