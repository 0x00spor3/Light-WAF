// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Outcome classes and fitness on real evaluations, and the two orthogonal flags
//! (`PREFILTER_UNSOUND`, `OUT_OF_SCOPE_SURFACE`) surfacing through a search and the report.

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use std::collections::BTreeMap;

use ablated_rules::table_a7;
use waf_adversarial::ablated::{collapse_sql_comments, sqli_rules};
use waf_adversarial::fitness::{Fitness, Head};
use waf_adversarial::mutator::sqli_mutators;
use waf_adversarial::oracle::{PrefilterViolation, THRESHOLD};

use waf_adversarial::search::{self, Hit, Mode, SearchConfig};
use waf_adversarial::seeds::SeedSet;
use waf_adversarial::{
    report, AblatedOracle, AblatedRule, Channel, Class, Decision, Eval, Oracle, Outcome, PipelineOracle, Probe, Seed,
};

fn seed(payload: &str, context: &str) -> Seed {
    Seed {
        id: "t-seed".to_string(),
        module: "sqli".to_string(),
        family: "test".to_string(),
        probe: Probe::new(Channel::query("id"), payload),
        context: context.to_string(),
        dialects: Vec::new(),
        min_pl: 1,
        source: "manual".to_string(),
    }
}

fn empty_set() -> SeedSet {
    SeedSet { seeds: Vec::new(), skipped: Vec::new(), contexts: BTreeMap::new() }
}

/// The REAL pipeline, except that the `sqli` module's contributions come from the
/// [`AblatedOracle`] over a supplied table: every other module (here
/// `hdr-crlf-control-char`) still fires for real, so B1-incidental is observable on a
/// bypass that a fixture keeps open whatever later fixes do to the real `sqli` rules. The
/// score and the decision at `T` are recomputed from the merged contributions; a request
/// that never reaches inspection keeps the real outcome.
struct AblatedSqliPipeline {
    real: PipelineOracle,
    sqli: AblatedOracle,
}

impl AblatedSqliPipeline {
    fn new(pl: u8, table: &[AblatedRule]) -> Self {
        Self { real: PipelineOracle::new(pl), sqli: AblatedOracle::new(pl, table, Some(collapse_sql_comments)).unwrap() }
    }
}

impl Oracle for AblatedSqliPipeline {
    fn eval(&self, p: &Probe) -> Eval {
        let real = self.real.eval(p);
        if real.verdict == Decision::Reject || real.normalization_failed {
            return real;
        }
        let mut contributions: Vec<_> = real.contributions.into_iter().filter(|c| c.module != "sqli").collect();
        contributions.extend(self.sqli.eval(p).contributions);
        let score = contributions.iter().map(|c| c.points).sum();
        let verdict = if score >= THRESHOLD { Decision::Block } else { Decision::Allow };
        Eval {
            score,
            rules: contributions.iter().map(|c| c.rule_id.clone()).collect(),
            contributions,
            verdict,
            fast_verdict: verdict,
            fastpath_skipped: false,
            normalization_failed: false,
            prefilter: Vec::new(),
        }
    }
}

/// An open `sqli` bypass with a `%0a`: B0 at PL1; at PL2-3 only `hdr-crlf-control-char`
/// fires (the `%0a`), so B1-incidental — not B1 — for `sqli`, and a bypass in both views.
/// A plain blocked payload is BLOCKED.
///
/// The open bypass comes from a FIXTURE, never from the real WAF: `1 OR NOT 0` on the A7
/// table (`sqli-tautology-or` / `-and` as before M2 famiglia 6), with the other modules
/// real ([`AblatedSqliPipeline`]). The example used to be a real open gap and broke at
/// every fix (the PR-0 line comment until famiglia 5, then `OR NOT 0` until famiglia 6).
/// Bite: on the current table the same probe is BLOCKED, so the fixture is what keeps it
/// open.
#[test]
fn b1_incidental_comes_from_the_contributions() {
    let fixed = Probe::new(Channel::RawQuery, "id=1%20UNION%23x%0aSELECT%201,2");
    assert_eq!(Class::of(&PipelineOracle::new(1).eval(&fixed), "sqli"), Class::Blocked, "famiglia 5 regressed");
    let probe = Probe::new(Channel::RawQuery, "id=1%20OR%20NOT%200%0a");
    for pl in 1..=3u8 {
        let current = AblatedSqliPipeline::new(pl, &sqli_rules()).eval(&probe);
        assert_eq!(Class::of(&current, "sqli"), Class::Blocked, "PL{pl}: current table {current:?}");
    }
    for (pl, want) in [(1u8, Class::B0), (2, Class::B1Incidental), (3, Class::B1Incidental)] {
        let eval = AblatedSqliPipeline::new(pl, &table_a7()).eval(&probe);
        let o = Outcome::of(&probe, &eval, "sqli");
        assert_eq!(o.class, want, "PL{pl}: {eval:?}");
        assert!(o.is_bypass() && o.is_module_bypass() && !o.out_of_scope && !o.prefilter_unsound);
        if want == Class::B1Incidental {
            assert!(eval.contributions.iter().all(|c| c.module != "sqli") && !eval.rules.is_empty());
            // The same evaluation for ANOTHER target is a plain B1 (its module fired).
            let other = &eval.contributions[0].module;
            assert_eq!(Class::of(&eval, other), Class::B1);
        }
    }
    let blocked = Probe::new(Channel::query("id"), "1 UNION SELECT 1,2");
    let eval = PipelineOracle::new(1).eval(&blocked);
    assert_eq!(Class::of(&eval, "sqli"), Class::Blocked);
    assert!(!Outcome::of(&blocked, &eval, "sqli").is_bypass());
}

/// A non-blocked outcome on a deny-listed header is OUT_OF_SCOPE_SURFACE, never a bypass.
#[test]
fn out_of_scope_channels_are_not_bypasses() {
    let probe = Probe::new(Channel::user_agent(), "1 UNION SELECT 1,2");
    let eval = PipelineOracle::new(3).eval(&probe);
    let o = Outcome::of(&probe, &eval, "sqli");
    assert!(o.out_of_scope && o.class.is_allowed(), "{eval:?}");
    assert!(o.is_out_of_scope_surface() && !o.is_bypass() && !o.is_module_bypass());
    let in_scope = Probe::new(Channel::header("x-a"), "1 UNION SELECT 1,2");
    assert!(!Outcome::of(&in_scope, &PipelineOracle::new(3).eval(&in_scope), "sqli").out_of_scope);
}

#[test]
fn fitness_is_lexicographic_in_the_plan_order() {
    let f = |blocked, score, rules, multiplicity, len| Fitness { blocked, score, rules, multiplicity, len };
    // Each key dominates every later one.
    assert!(f(0, 99, 9, 9, 999) < f(1, 0, 0, 0, 0));
    assert!(f(1, 5, 9, 9, 999) < f(1, 6, 0, 0, 0));
    assert!(f(1, 6, 1, 9, 999) < f(1, 6, 2, 0, 0));
    assert!(f(1, 6, 1, 1, 999) < f(1, 6, 1, 2, 0));
    assert!(f(1, 6, 1, 1, 10) < f(1, 6, 1, 1, 11));
    let eval = PipelineOracle::new(1).eval(&Probe::new(Channel::query("id"), "1 UNION SELECT 1,2"));
    let head = Head::of(&eval);
    assert_eq!((head.blocked, head.score, head.rules), (1, eval.score, 1));
}

/// Key 4 counts (inspected value, rule) pairs over every value the module scans (a JSON
/// leaf also reaches the derived surfaces): a second leaf with the same attack adds pairs
/// at the same score; the collapsed copies are counted exactly when the collapse is on.
/// The real oracle agrees with the faithful emulation.
#[test]
fn match_multiplicity_counts_value_rule_pairs() {
    let real = PipelineOracle::new(1);
    let emulated = AblatedOracle::new(1, &sqli_rules(), Some(collapse_sql_comments)).unwrap();
    let no_collapse = AblatedOracle::new(1, &sqli_rules(), None).unwrap();
    let mult = |o: &dyn Oracle, p: &Probe| Fitness::of(o, p, &o.eval(p)).multiplicity;
    let one = Probe::new(Channel::JsonRaw, r#"{"a":"1 UNION SELECT 1"}"#);
    let two = Probe::new(Channel::JsonRaw, r#"{"a":"1 UNION SELECT 1","b":"2 UNION SELECT 2"}"#);
    let collapsed = Probe::new(Channel::JsonRaw, r#"{"a":"1 UNION/**/SELECT 1"}"#);
    for o in [&real as &dyn Oracle, &emulated] {
        let (m1, m2) = (mult(o, &one), mult(o, &two));
        assert!(m1 >= 1 && m2 > m1, "one leaf {m1}, two leaves {m2}");
        // Diagnostic only: same verdict and score for both shapes.
        assert_eq!(o.eval(&one).score, o.eval(&two).score);
    }
    assert!(mult(&emulated, &collapsed) > mult(&no_collapse, &collapsed));
    assert_eq!(mult(&no_collapse, &one), mult(&emulated, &one), "no comment: nothing to collapse");
    for p in [&one, &two, &collapsed] {
        assert_eq!(mult(&real, p), mult(&emulated, p), "{p:?}");
    }
}

/// A fake oracle whose fast path "diverges" on every block comment: the search must
/// record each divergence with the probe and the evaluation index, keep searching, and
/// the run / report must show it.
struct UnsoundOnComments(AblatedOracle);

impl Oracle for UnsoundOnComments {
    fn eval(&self, p: &Probe) -> Eval {
        let mut e = self.0.eval(p);
        if p.payload.contains("/**/") {
            e.fast_verdict = Decision::Allow;
            e.prefilter.push(PrefilterViolation::DecisionMismatch { full: e.verdict, fast: Decision::Allow });
        }
        e
    }
}

#[test]
fn prefilter_unsound_surfaces_in_the_run_and_the_report() {
    let s = seed("1 UNION SELECT username,password FROM users", "numeric");
    let oracle = UnsoundOnComments(AblatedOracle::new(1, &sqli_rules(), Some(collapse_sql_comments)).unwrap());
    let set = SeedSet { seeds: vec![s.clone()], ..empty_set() };
    let cfg = SearchConfig::new("sqli", 300).with_mode(Mode::FirstB0);
    let run = search::run(&set, &[(1, &oracle as &dyn Oracle)], &sqli_mutators(), &cfg, 1);
    assert!(run.prefilter_unsound());
    let (r, f) = run.prefilter_findings().next().unwrap();
    assert!(f.evaluation > 0 && f.probe.payload.contains("/**/") && r.seed_id == "t-seed", "{f:?}");
    assert!(run.runs[0].evaluations > f.evaluation, "the search went on after the divergence");
    let text = report::render(&run, "fake");
    let section = &text[text.find("## PREFILTER_UNSOUND").unwrap()..text.find("## OUT_OF_SCOPE_SURFACE").unwrap()];
    assert!(section.contains("P0 prefilter bug") && section.contains("`t-seed` PL1"), "{section}");
}

#[test]
fn out_of_scope_hits_are_listed_in_their_section() {
    let s = seed("1 UNION SELECT 1,2", "numeric");
    let oracle = PipelineOracle::new(1);
    let ms = sqli_mutators();
    let set = SeedSet { seeds: vec![s.clone()], ..empty_set() };
    let mut run = search::run(&set, &[(1, &oracle as &dyn Oracle)], &ms, &SearchConfig::new("sqli", 5), 1);
    let empty = report::render(&run, "real");
    assert!(section(&empty, "## OUT_OF_SCOPE_SURFACE").contains("None."));
    // S10 never targets a deny-listed header, so the section is always empty on a real
    // run: plant one out-of-scope outcome to check its rendering.
    let probe = Probe::new(Channel::user_agent(), "1 UNION SELECT 1,2");
    let eval = oracle.eval(&probe);
    let hit = Hit { outcome: Outcome::of(&probe, &eval, "sqli"), probe, chain: Vec::new(), evaluation: 1, score: eval.score, rules: eval.rules };
    run.runs[0].out_of_scope.push(hit);
    let text = report::render(&run, "real");
    let oos = section(&text, "## OUT_OF_SCOPE_SURFACE");
    assert!(oos.contains("header:user-agent") && !oos.contains("None."), "{oos}");
    // Not counted anywhere else.
    assert!(!section(&text, "## Bypasses").contains("user-agent"));

}

fn section<'a>(text: &'a str, title: &str) -> &'a str {
    let start = text.find(title).unwrap();
    let rest = &text[start + title.len()..];
    let end = rest.find("\n## ").unwrap_or(rest.len());
    &rest[..end]
}
