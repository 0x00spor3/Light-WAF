// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The PR gate (plan §2.8, PR-5b) and the tests that make it bite.
//!
//! `pr_gate` runs the fixed search of `baseline/gate.toml` on the real pipeline and fails
//! on a fingerprint `baseline/sqli.json` does not have, on `PREFILTER_UNSOUND`, on a panic,
//! or — without comparing anything — when the baseline was generated with another
//! `SKELETON_VERSION` or other gate parameters. The same check is
//! `cargo run -p waf-adversarial -- --gate`. The gate's search runs ONCE per test binary
//! (shared by the tests below through a `OnceLock`); one test runs it again with another
//! master seed of `baseline_master_seeds`.
//!
//! **The fixture gate (M2 famiglia 7).** The tests of the gate's MECHANICS (a new
//! fingerprint fails, one no longer observed is listed, the triage survives an update, a
//! hand edit is rejected, the baseline is the union of its master seeds, every finding is
//! transported intact…) need findings and a non-empty baseline. They used to take them
//! from the real WAF, i.e. from an open gap; since famiglia 7 the real gate finds nothing.
//! They run on the FIXTURE gate instead: the committed `gate.toml` and gate seeds, on the
//! A8 fixture (`sqli-union-select` before famiglia 7, no `sqli-set-operator`: the
//! set-operator family open again), with a baseline built in memory the way
//! `--update-baseline` builds it (every `baseline_master_seeds` run). The real gate
//! (`pr_gate`) stays on the real WAF and must work with an empty baseline
//! (`real_gate_works_with_an_empty_baseline`).

#[path = "fixtures/ablated_rules.rs"]
mod ablated_rules;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use std::collections::BTreeSet;

use waf_adversarial::gate::{
    self, default_baseline_dir, Baseline, Entry, Failure, GateConfig, GateError, GateParams, GateRun, Triage,
    TriageStatus, FORMAT_VERSION, UPDATE_COMMAND,
};
use waf_adversarial::ablated::{collapse_sql_comments, sqli_rules};
use waf_adversarial::mutator::{sqli_mutators, Backend, Mutator, Point, Subject};
use waf_adversarial::oracle::PrefilterViolation;
use waf_adversarial::seeds::{self, SeedSet};
use waf_adversarial::{finding, replay, AblatedOracle, Eval, Finding, Oracle, PipelineOracle, Probe, SKELETON_VERSION};

fn gate_file() -> PathBuf {
    default_baseline_dir().join("gate.toml")
}

fn baseline_file() -> PathBuf {
    Baseline::path(&default_baseline_dir(), "sqli")
}

/// Where new findings are written for `--replay`.
fn replay_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("pr_gate")
}

fn shipped() -> SeedSet {
    seeds::load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/seeds")), "sqli").expect("shipped seeds load")
}

/// The committed gate configuration, its seeds, parameters and baseline.
struct Setup {
    cfg: GateConfig,
    gate_set: SeedSet,
    params: GateParams,
    baseline: Baseline,
}

fn setup() -> Setup {
    let cfg = GateConfig::load(&gate_file()).unwrap_or_else(|e| panic!("{e}"));
    let gate_set = cfg.select(&shipped(), &gate_file()).unwrap_or_else(|e| panic!("{e}"));
    let params = GateParams::of(&cfg, &gate_set, &sqli_mutators());
    let baseline = Baseline::load(&baseline_file())
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("{} is missing: create it with `{UPDATE_COMMAND}`", baseline_file().display()));
    Setup { cfg, gate_set, params, baseline }
}

fn refs<O: Oracle>(oracles: &[(u8, O)]) -> Vec<(u8, &dyn Oracle)> {
    oracles.iter().map(|(pl, o)| (*pl, o as &dyn Oracle)).collect()
}

/// The gate's search of `cfg` on the real pipeline.
fn search(cfg: &GateConfig, gate_set: &SeedSet) -> GateRun {
    let started = Instant::now();
    let oracles: Vec<(u8, PipelineOracle)> = cfg.pls.iter().map(|&pl| (pl, PipelineOracle::new(pl))).collect();
    let threads = gate::default_threads();
    let g = gate::execute(cfg, gate_set, &refs(&oracles), &sqli_mutators(), threads);
    let units = || g.runs.iter().flat_map(|run| &run.runs);
    let evaluations: u64 = units().map(|r| r.evaluations).sum();
    let shrink: u64 = units().flat_map(|r| &r.shrunk).map(|s| s.evaluations).sum();
    eprintln!(
        "pr_gate search (master seed {}): {} runs, {evaluations} search + {shrink} shrink evaluations, {} gated \
         fingerprints, {threads} thread(s), {:.2} s",
        cfg.master_seed,
        units().count(),
        g.gated.len(),
        started.elapsed().as_secs_f64()
    );
    g
}

/// The gate's search on the real pipeline, once per test binary.
fn gate_run() -> &'static GateRun {
    static RUN: OnceLock<GateRun> = OnceLock::new();
    RUN.get_or_init(|| {
        let s = setup();
        search(&s.cfg, &s.gate_set)
    })
}

/// `(PL, fingerprint)` of every gated finding of `g`.
fn gated_keys(g: &GateRun) -> BTreeSet<(u8, String)> {
    g.gated.iter().map(|f| (f.pl, f.fingerprint.clone())).collect()
}

/// The committed baseline file, with `\n` line ends.
fn committed_text() -> String {
    std::fs::read_to_string(baseline_file()).unwrap().replace("\r\n", "\n")
}

// ── the fixture gate ────────────────────────────────────────────────────────────

/// The A8 fixture at `pl`: the current `sqli` table with the set-operator family open
/// (`sqli-union-select` before M2 famiglia 7, no `sqli-set-operator`), current collapse.
fn fixture_oracle(pl: u8) -> AblatedOracle {
    AblatedOracle::new(pl, &ablated_rules::table_a8(), Some(collapse_sql_comments)).unwrap()
}

/// The gate's search of `cfg` (one master seed, or `--update-baseline`'s union with
/// `baseline`) on the A8 fixture.
fn fixture_search(cfg: &GateConfig, gate_set: &SeedSet, baseline: bool) -> GateRun {
    let oracles: Vec<(u8, AblatedOracle)> = cfg.pls.iter().map(|&pl| (pl, fixture_oracle(pl))).collect();
    let threads = gate::default_threads();
    if baseline {
        gate::execute_baseline(cfg, gate_set, &refs(&oracles), &sqli_mutators(), threads)
    } else {
        gate::execute(cfg, gate_set, &refs(&oracles), &sqli_mutators(), threads)
    }
}

/// The committed gate's run (master seed 1) on the fixture, once per test binary.
fn fixture_run() -> &'static GateRun {
    static RUN: OnceLock<GateRun> = OnceLock::new();
    RUN.get_or_init(|| {
        let s = setup();
        let g = fixture_search(&s.cfg, &s.gate_set, false);
        assert!(g.gated.len() >= 3, "the fixture gate finds {} gated fingerprints: it has no gap open", g.gated.len());
        g
    })
}

/// The fixture's baseline: what `--update-baseline` would write for the committed gate
/// parameters on the fixture (the union of every `baseline_master_seeds` run), once per
/// test binary.
fn fixture_baseline() -> &'static Baseline {
    static BASELINE: OnceLock<Baseline> = OnceLock::new();
    BASELINE.get_or_init(|| {
        let s = setup();
        let g = fixture_search(&s.cfg, &s.gate_set, true);
        let (b, _) = gate::update(None, s.params.clone(), &g.gated, &g.found_by).unwrap();
        // Through the file form, like the committed one.
        Baseline::parse(&b.render(), Path::new("fixture.json")).unwrap_or_else(|e| panic!("{e}"))
    })
}

/// The fixture baseline as file text.
fn fixture_text() -> String {
    fixture_baseline().render()
}

/// The fixture gate passes on its own baseline (what the tests below start from).
#[test]
fn fixture_gate_passes_on_its_baseline() {
    let s = setup();
    let (verdict, _) = gate::check(fixture_baseline(), &s.params, SKELETON_VERSION, || fixture_run().clone());
    assert!(verdict.passed(), "{}", gate::render(&verdict, Path::new("fixture.json"), &replay_dir()));
    assert!(verdict.no_longer_observed.is_empty(), "{:?}", verdict.no_longer_observed);
}

/// THE gate.
#[test]
fn pr_gate() {
    let s = setup();
    let (verdict, _) = gate::check(&s.baseline, &s.params, SKELETON_VERSION, || gate_run().clone());
    gate::write_replay_files(&replay_dir(), &verdict).expect("write the new findings");
    let text = gate::render(&verdict, &baseline_file(), &replay_dir());
    eprint!("{text}");
    assert!(verdict.passed(), "{text}");
}

/// The committed baseline is in the canonical, diff-friendly form `--update-baseline`
/// writes (one entry per line), so a regeneration diffs only what changed. Only the
/// entry lines may differ from it, by the spacing / key order of a triage edited by hand.
#[test]
fn committed_baseline_is_canonical() {
    let text = committed_text();
    let b = Baseline::parse(&text, &baseline_file()).unwrap();
    let is_entry = |l: &&str| l.trim_start().starts_with("{\"fingerprint\"");
    let rendered = b.render();
    let frame = |t: &str| t.lines().filter(|l| !is_entry(l)).map(str::to_string).collect::<Vec<_>>();
    assert_eq!(frame(&text), frame(&rendered), "everything but the entry lines is canonical");
    assert_eq!(text.lines().filter(is_entry).count(), b.entries.len(), "one entry per line");
    assert!(text.ends_with("]\n}\n"));
}

/// Bite of the gate: a fingerprint the baseline lacks fails it, with the message of
/// plan §2.8 (fingerprint, PL, channel, skeleton, minimized payload, the `--replay` and
/// `--update-baseline` commands, "may be pre-existing"), and the replay file it points
/// to replays exactly (on the oracle that found it). On the fixture gate.
#[test]
fn removing_a_baseline_entry_fails_the_gate() {
    let g = fixture_run();
    let baseline = fixture_baseline();
    // An entry the run does produce (a baseline may also hold entries that are no longer
    // observed).
    let i = baseline
        .entries
        .iter()
        .position(|e| g.gated.iter().any(|f| f.pl == e.pl && f.fingerprint == e.fingerprint))
        .expect("the run reproduces some baseline entry");
    let mut b = baseline.clone();
    let removed = b.entries.remove(i);
    let verdict = gate::compare(&b, g);
    let new: Vec<&Finding> = verdict
        .failures
        .iter()
        .map(|f| match f {
            Failure::NewFingerprint(f) => f.as_ref(),
            other => panic!("unexpected failure {other:?}"),
        })
        .collect();
    assert_eq!(new.len(), 1, "exactly the removed fingerprint is new");
    let f = new[0];
    assert_eq!((f.pl, f.fingerprint.as_str()), (removed.pl, removed.fingerprint.as_str()));

    let dir = replay_dir().join("bite");
    gate::write_replay_files(&dir, &verdict).unwrap();
    let text = gate::render(&verdict, &baseline_file(), &dir);
    let replay_path = gate::replay_file(&dir, f);
    for needle in [
        "gate FAILED".to_string(),
        format!("NEW bypass fingerprint {} (sqli PL{}", f.fingerprint, f.pl),
        format!("channel:    {} ({})", f.channel_type, f.channel_name),
        format!("skeleton:   {}", f.skeleton),
        format!("payload:    {:?}", f.payload),
        format!("{} {}", gate::REPLAY_COMMAND, replay_path.display()),
        UPDATE_COMMAND.to_string(),
        "PRE-EXISTING bypass".to_string(),
    ] {
        assert!(text.contains(&needle), "missing {needle:?} in:\n{text}");
    }
    // The file the message points to is a valid --replay input that replays exactly.
    let written = Finding::parse_one(&std::fs::read_to_string(&replay_path).unwrap()).unwrap();
    let diffs = replay::replay(&written, &shipped(), &fixture_oracle(written.pl), &sqli_mutators());
    assert!(diffs.is_empty(), "{diffs:?}");
}

/// A baseline fingerprint the run no longer finds does NOT fail the gate. It is listed
/// when the gate's master seed (1) is among the ones that found it (`found_by`), and
/// only counted otherwise: the gate's run cannot tell whether another master seed's
/// fingerprint still exists.
#[test]
fn a_fingerprint_no_longer_observed_is_listed_not_failed() {
    let baseline = fixture_baseline();
    let base = gate::compare(baseline, fixture_run());
    let ghost = |skeleton: &str, found_by: Vec<u64>| {
        let mut e = baseline.entries[0].clone();
        e.skeleton = skeleton.to_string();
        e.fingerprint = finding::fingerprint(&e.class, &e.module, &e.channel_type, e.pl, &e.skeleton);
        e.found_by = found_by;
        e
    };
    let by1 = ghost("N union CMT_BLOCK select ghost", vec![1, 4]);
    let by3 = ghost("N union CMT_BLOCK select other ghost", vec![3]);
    let mut b = baseline.clone();
    b.entries.push(by1.clone());
    b.entries.push(by3.clone());
    let verdict = gate::compare(&b, fixture_run());
    assert!(verdict.passed(), "{verdict:?}");
    assert!(verdict.no_longer_observed.contains(&by1));
    assert!(!verdict.no_longer_observed.contains(&by3));
    assert_eq!(verdict.no_longer_observed.len(), base.no_longer_observed.len() + 1);
    assert_eq!(verdict.not_checkable, base.not_checkable + 1);
    let text = gate::render(&verdict, &baseline_file(), &replay_dir());
    assert!(text.contains("no longer observed") && text.contains(&by1.fingerprint), "{text}");
    assert!(!text.contains(&by3.fingerprint), "{text}");
    assert!(text.contains("found only by other master seeds"), "{text}");
}

/// On a union baseline (the fixture's), the gate lists as "no longer observed" only
/// entries its own master seed had found; the fingerprints that only other master seeds
/// found and that this run does not reach are a count. Bite: ignoring `found_by` lists them
/// again.
#[test]
fn only_the_gate_master_seed_entries_are_listed_as_no_longer_observed() {
    let baseline = fixture_baseline();
    let g = fixture_run();
    let found = gated_keys(g);
    let others_only =
        baseline.entries.iter().filter(|e| !e.found_by.contains(&1) && !found.contains(&(e.pl, e.fingerprint.clone())));
    let others_only = others_only.count();
    assert!(others_only > 0, "no entry only other master seeds found: the test would not bite");
    let verdict = gate::compare(baseline, g);
    for e in &verdict.no_longer_observed {
        assert!(e.found_by.contains(&1), "{} (found_by {:?}) listed", e.fingerprint, e.found_by);
    }
    assert_eq!(verdict.not_checkable, others_only);
    eprintln!(
        "{} listed as no longer observed, {} not checkable (found only by other master seeds)",
        verdict.no_longer_observed.len(),
        verdict.not_checkable
    );
}

/// With `SKELETON_VERSION` bumped and the baseline not regenerated, the gate fails with
/// the explicit "regenerate" error and does NOT run nor compare: comparing would report
/// every gated finding as a new bypass.
#[test]
fn skeleton_version_bump_asks_to_regenerate() {
    let s = setup();
    let next = SKELETON_VERSION + 1;
    let (verdict, run) = gate::check(&s.baseline, &s.params, next, || -> GateRun { panic!("the search must not run") });
    assert!(run.is_none());
    assert_eq!(verdict.failures, [Failure::SkeletonVersion { module: "sqli".into(), baseline: SKELETON_VERSION, current: next }]);
    let text = gate::render(&verdict, &baseline_file(), &replay_dir());
    let expected = format!("baseline must be regenerated (SKELETON_VERSION {SKELETON_VERSION} → {next})");
    assert!(text.contains(&expected) && text.contains(UPDATE_COMMAND), "{text}");
    assert!(!text.contains("NEW bypass"), "{text}");

    // What the preflight prevents: the same findings, fingerprinted at the next version,
    // are ALL unknown to the baseline (on the fixture gate, which has findings).
    let g = fixture_run();
    let known: Vec<&str> = fixture_baseline().entries.iter().map(|e| e.fingerprint.as_str()).collect();
    let unknown_at_next = g
        .gated
        .iter()
        .filter(|f| {
            let fp = finding::fingerprint_at(next, &f.class, &f.module, &f.channel_type, f.pl, &f.skeleton);
            !known.contains(&fp.as_str())
        })
        .count();
    assert!(!g.gated.is_empty());
    assert_eq!(unknown_at_next, g.gated.len());

    // A baseline of another version is reported as such even when its format changed.
    let old = Baseline::parse(r#"{"format_version": 2, "skeleton_version": 0, "fingerprints": []}"#, Path::new("old.json"))
        .unwrap();
    let (verdict, _) = gate::check(&old, &s.params, SKELETON_VERSION, || -> GateRun { panic!("the search must not run") });
    assert_eq!(verdict.failures, [Failure::SkeletonVersion { module: "sqli".into(), baseline: 0, current: SKELETON_VERSION }]);
}

/// Other gate parameters than the baseline's (gate.toml, a gate seed's definition): the
/// explicit "regenerate" error naming what changed, without running nor comparing.
#[test]
fn changed_gate_parameters_ask_to_regenerate() {
    let s = setup();
    let regenerate = |params: &GateParams| {
        let (verdict, run) = gate::check(&s.baseline, params, SKELETON_VERSION, || -> GateRun { panic!("the search must not run") });
        assert!(run.is_none());
        let [Failure::ParamsChanged { differences, .. }] = verdict.failures.as_slice() else {
            panic!("expected one ParamsChanged, got {:?}", verdict.failures)
        };
        let text = gate::render(&verdict, &baseline_file(), &replay_dir());
        assert!(text.contains("baseline must be regenerated (gate parameters changed: "), "{text}");
        assert!(text.contains(UPDATE_COMMAND), "{text}");
        differences.clone()
    };

    let mut cfg = s.cfg.clone();
    cfg.budget = 1000;
    assert_eq!(regenerate(&GateParams::of(&cfg, &s.gate_set, &sqli_mutators())), ["budget: 2000 → 1000"]);

    // The master seeds the baseline is the union of.
    let mut cfg = s.cfg.clone();
    assert_eq!(cfg.baseline_master_seeds, [1, 2, 3, 4, 5, 6, 7]);
    cfg.baseline_master_seeds.pop();
    assert_eq!(
        regenerate(&GateParams::of(&cfg, &s.gate_set, &sqli_mutators())),
        ["baseline_master_seeds: [1,2,3,4,5,6,7] → [1,2,3,4,5,6]"]
    );

    let mut cfg = s.cfg.clone();
    let last = cfg.seeds.pop().expect("the gate has seeds");
    let fewer = cfg.select(&shipped(), &gate_file()).unwrap();
    let d = regenerate(&GateParams::of(&cfg, &fewer, &sqli_mutators()));
    assert!(d.iter().any(|d| d.starts_with(&format!("seeds: removed [\"{last}\"]"))), "{d:?}");

    // Same ids, one seed's payload edited (in seeds/*.toml or in the corpus).
    let mut edited = s.gate_set.clone();
    edited.seeds[0].probe.payload.push(' ');
    let d = regenerate(&GateParams::of(&s.cfg, &edited, &sqli_mutators()));
    assert_eq!(d.len(), 1);
    assert!(d[0].starts_with("seed_definitions: "), "{d:?}");
}

/// A mutator that offers no point: what a new mutator looks like to the gate's parameters.
struct Fake;

impl Mutator for Fake {
    fn id(&self) -> &'static str {
        "s99-fake"
    }
    fn forms(&self) -> Vec<&'static str> {
        vec!["fake"]
    }
    fn backend(&self) -> Backend {
        Backend::None
    }
    fn preserves_semantics(&self) -> bool {
        true
    }
    fn points(&self, _: &Subject) -> Vec<Point> {
        Vec::new()
    }
    fn apply(&self, s: &Subject, _: &Point) -> Subject {
        s.clone()
    }
}

/// FUZZ-SHRINK-S11 D-4: the module's mutator registry (ids, order, declared forms) is part of
/// the gate parameters. A mutator added, removed or reordered asks to regenerate the
/// baseline, naming `mutator_registry`, with no lexer change. Bite: the same changed
/// registry with the fingerprint left as recorded (the parameters without it) is accepted,
/// and the search runs on the old baseline.
#[test]
fn changed_mutator_registry_asks_to_regenerate() {
    let s = setup();
    let regenerate = |params: &GateParams| {
        let (verdict, run) = gate::check(&s.baseline, params, SKELETON_VERSION, || -> GateRun { panic!("the search must not run") });
        assert!(run.is_none());
        let [Failure::ParamsChanged { differences, .. }] = verdict.failures.as_slice() else {
            panic!("expected one ParamsChanged, got {:?}", verdict.failures)
        };
        assert!(gate::render(&verdict, &baseline_file(), &replay_dir()).contains("baseline must be regenerated"));
        differences.clone()
    };
    let only_registry = |d: Vec<String>| {
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].starts_with("mutator_registry: "), "{d:?}");
    };

    let mut added = sqli_mutators();
    added.push(Box::new(Fake));
    let with_fake = GateParams::of(&s.cfg, &s.gate_set, &added);
    only_registry(regenerate(&with_fake));

    let mut removed = sqli_mutators();
    removed.pop();
    only_registry(regenerate(&GateParams::of(&s.cfg, &s.gate_set, &removed)));

    let mut reordered = sqli_mutators();
    reordered.swap(0, 1);
    only_registry(regenerate(&GateParams::of(&s.cfg, &s.gate_set, &reordered)));

    // The bite: without the registry in the parameters, the added mutator goes unnoticed.
    let without = GateParams { mutator_registry: s.params.mutator_registry.clone(), ..with_fake };
    assert_eq!(without, s.params);
    let (verdict, run) = gate::check(&s.baseline, &without, SKELETON_VERSION, || gate_run().clone());
    assert!(run.is_some(), "the search ran on the old baseline");
    assert!(!verdict.failures.iter().any(|f| matches!(f, Failure::ParamsChanged { .. })), "{:?}", verdict.failures);
}

/// A seed id of gate.toml the loader does not produce is an explicit error, never a
/// silently skipped seed; malformed configurations are rejected too.
#[test]
fn unknown_gate_seed_is_an_error() {
    let toml = |seeds: &str, extra: &str| {
        format!(
            "module = \"sqli\"\nmaster_seed = 1\nbudget = 10\nmode = \"first-b0\"\npls = [1]\n\
             assumptions = [\"none\"]\nseeds = [{seeds}]\n{extra}"
        )
    };
    let file = Path::new("gate.toml");
    let cfg = GateConfig::parse(&toml("\"sqli-seed-union\", \"sqli-no-such-seed\"", ""), file).unwrap();
    let err = cfg.select(&shipped(), file).unwrap_err();
    assert_eq!(err, GateError::UnknownSeed { file: file.into(), id: "sqli-no-such-seed".into(), module: "sqli".into() });
    assert!(err.to_string().contains("gate seed \"sqli-no-such-seed\" does not exist"), "{err}");

    let bad = |seeds: &str, extra: &str| GateConfig::parse(&toml(seeds, extra), file).unwrap_err().to_string();
    assert!(bad("\"a\", \"a\"", "").contains("listed twice"));
    assert!(bad("", "").contains("`seeds` is empty"));
    assert!(bad("\"a\"", "k = 3").contains("`k` only applies"));
    assert!(bad("\"a\"", "threads = 3").contains("unknown field"));
    let bad_assumption = toml("\"a\"", "").replace("[\"none\"]", "[\"nosql\"]");
    assert!(GateConfig::parse(&bad_assumption, file).unwrap_err().to_string().contains("unknown assumption"));
    let bad_pl = toml("\"a\"", "").replace("pls = [1]", "pls = [2, 1]");
    assert!(GateConfig::parse(&bad_pl, file).unwrap_err().to_string().contains("`pls` must be ascending"));
    assert!(bad("\"a\"", "baseline_master_seeds = [2, 3]").contains("must contain the gate's `master_seed` 1"));
    assert!(bad("\"a\"", "baseline_master_seeds = [1, 2, 1]").contains("master seed 1 listed twice"));
    // Absent: the gate's master seed alone.
    let cfg = GateConfig::parse(&toml("\"a\"", ""), file).unwrap();
    assert_eq!(cfg.baseline_master_seeds, [1]);
}

/// `--update-baseline` keeps the triage of the fingerprints that survive, drops the
/// vanished ones (listed, with their triage) and adds the new ones without triage.
#[test]
fn update_keeps_the_triage_of_surviving_fingerprints() {
    let s = setup();
    let g = fixture_run();
    let (mut old, _) = gate::update(None, s.params.clone(), &g.gated, &g.found_by).unwrap();
    assert!(old.entries.len() >= 3);
    let accepted = Triage { status: TriageStatus::Accepted, reason: "accepted limit, see M2".to_string() };
    let open = Triage { status: TriageStatus::Open, reason: String::new() };
    old.entries[0].triage = Some(accepted.clone());
    old.entries[1].triage = Some(open.clone());
    let gone = old.entries[1].clone();
    let fresh = old.entries.remove(2); // not in the old baseline: comes back as "added"

    // The new run lost entry 1's fingerprint.
    let gated: Vec<Finding> =
        g.gated.iter().filter(|f| !(f.pl == gone.pl && f.fingerprint == gone.fingerprint)).cloned().collect();
    let (new, summary) = gate::update(Some(&old), s.params.clone(), &gated, &g.found_by).unwrap();
    let by_fp = |b: &Baseline, fp: &str| b.entries.iter().find(|e| e.fingerprint == fp).cloned();
    assert_eq!(by_fp(&new, &old.entries[0].fingerprint).and_then(|e| e.triage), Some(accepted));
    assert_eq!(by_fp(&new, &gone.fingerprint), None);
    assert_eq!(summary.removed, std::slice::from_ref(&gone));
    assert_eq!(summary.removed[0].triage, Some(open));
    assert_eq!(summary.added, [(fresh.pl, fresh.fingerprint.clone())]);
    assert_eq!(by_fp(&new, &fresh.fingerprint).and_then(|e| e.triage), None);
    assert_eq!(summary.kept, new.entries.len() - 1);

    // The triage survives the file round trip too.
    let text = new.render();
    assert!(text.contains(r#""triage":{"status":"accepted","reason":"accepted limit, see M2"}"#), "{text}");
    assert_eq!(Baseline::parse(&text, Path::new("b.json")).unwrap(), new);
}

/// Any hand edit of the baseline but a `triage` is rejected when loaded: an entry
/// field (fingerprinted or not), a removed entry, the parameters. On the fixture
/// baseline's file text (the committed one may have no entry); the parameters also on
/// the committed file.
#[test]
fn hand_edited_baseline_is_rejected() {
    let text = fixture_text();
    let b = Baseline::parse(&text, &baseline_file()).unwrap();
    let rejected = |edited: &str| {
        assert_ne!(edited, text, "the edit applied");
        Baseline::parse(edited, Path::new("b.json")).unwrap_err().to_string()
    };
    let field = |name: &str, value: &str| format!("\"{name}\":{}", serde_json::to_string(value).unwrap());

    let e = &b.entries[0];
    let err = rejected(&text.replacen(&field("skeleton", &e.skeleton), "\"skeleton\":\"N\"", 1));
    assert!(err.contains("does not match"), "{err}");
    let found_by = format!("\"found_by\":{}", serde_json::to_string(&e.found_by).unwrap());
    let line = text.lines().find(|l| l.contains(&format!("\"fingerprint\":\"{}\"", e.fingerprint))).unwrap();
    let err = rejected(&text.replacen(line, &line.replacen(&found_by, "\"found_by\":[1,2,3,4,5,6,7]", 1), 1));
    assert!(err.contains("`entries_fingerprint`"), "found_by: {err}");
    for (name, value, by) in [
        ("payload", e.payload.as_str(), "1 UNION SELECT 1"),
        ("assumption", e.assumption.as_str(), "app-decodes-base64"),
    ] {
        let line = text.lines().find(|l| l.contains(&format!("\"fingerprint\":\"{}\"", e.fingerprint))).unwrap();
        let edited_line = line.replacen(&field(name, value), &field(name, by), 1);
        let err = rejected(&text.replacen(line, &edited_line, 1));
        assert!(err.contains("`entries_fingerprint`") && err.contains("only `triage`"), "{name}: {err}");
    }
    // A removed entry line.
    let line = text.lines().find(|l| l.contains(&format!("\"fingerprint\":\"{}\"", b.entries[1].fingerprint))).unwrap();
    let err = rejected(&text.replacen(&format!("{line}\n"), "", 1));
    assert!(err.contains("`entries_fingerprint`"), "{err}");

    let err = rejected(&text.replacen("\"budget\": 2000", "\"budget\": 1000", 1));
    assert!(err.contains("`params_fingerprint`"), "{err}");
    let committed = committed_text();
    let edited = committed.replacen("\"budget\": 2000", "\"budget\": 1000", 1);
    assert_ne!(edited, committed);
    let err = Baseline::parse(&edited, Path::new("b.json")).unwrap_err().to_string();
    assert!(err.contains("`params_fingerprint`"), "committed: {err}");
}

/// Insert `triage` (raw JSON, hand-written) at the end of the line of `fingerprint`.
fn add_triage_by_hand(text: &str, fingerprint: &str, triage: &str) -> String {
    let line = text.lines().find(|l| l.contains(&format!("\"fingerprint\":\"{fingerprint}\""))).unwrap();
    assert!(!line.contains("triage"), "{line}");
    let close = line.rfind('}').unwrap();
    let edited = format!("{}, \"triage\": {triage}{}", &line[..close], &line[close..]);
    text.replacen(line, &edited, 1)
}

/// A `triage` added or changed BY HAND in the committed file (any spacing and key
/// order) is accepted by `Baseline::parse` and survives `--update-baseline` (its
/// `gate::update`); an `accepted` triage without a reason is rejected.
#[test]
fn hand_written_triage_is_accepted_and_survives_the_update() {
    let s = setup();
    let g = fixture_run();
    let text = fixture_text();
    let found = gated_keys(g);
    // Two entries the gate's run reproduces (they survive an update).
    let mut survivors =
        fixture_baseline().entries.iter().filter(|e| found.contains(&(e.pl, e.fingerprint.clone()))).map(|e| e.fingerprint.clone());
    let (a, b) = (survivors.next().unwrap(), survivors.next().unwrap());

    // Added by hand.
    let text = add_triage_by_hand(&text, &a, r#"{ "status": "open" }"#);
    let text = add_triage_by_hand(&text, &b, r#"{"reason": "accepted limit, see M2",  "status":"accepted"}"#);
    let parsed = Baseline::parse(&text, Path::new("b.json")).unwrap_or_else(|e| panic!("{e}"));
    let triage_of = |b: &Baseline, fp: &str| b.entries.iter().find(|e| e.fingerprint == fp).and_then(|e| e.triage.clone());
    let open = Triage { status: TriageStatus::Open, reason: String::new() };
    let accepted = Triage { status: TriageStatus::Accepted, reason: "accepted limit, see M2".to_string() };
    assert_eq!(triage_of(&parsed, &a), Some(open));
    assert_eq!(triage_of(&parsed, &b), Some(accepted.clone()));

    // Changed by hand: open → accepted, with a reason.
    let text = text.replacen(r#"{ "status": "open" }"#, r#"{ "status": "accepted", "reason": "fixed in #123" }"#, 1);
    let parsed = Baseline::parse(&text, Path::new("b.json")).unwrap_or_else(|e| panic!("{e}"));
    let fixed = Triage { status: TriageStatus::Accepted, reason: "fixed in #123".to_string() };
    assert_eq!(triage_of(&parsed, &a), Some(fixed.clone()));
    // An accepted triage needs a reason.
    let no_reason = text.replacen(r#""reason": "fixed in #123""#, r#""reason": " ""#, 1);
    let err = Baseline::parse(&no_reason, Path::new("b.json")).unwrap_err().to_string();
    assert!(err.contains("an `accepted` triage needs a `reason`"), "{err}");

    // The update keeps both, and writes them in the canonical form.
    let (new, summary) = gate::update(Some(&parsed), s.params.clone(), &g.gated, &g.found_by).unwrap();
    assert_eq!(triage_of(&new, &a), Some(fixed));
    assert_eq!(triage_of(&new, &b), Some(accepted));
    assert!(summary.kept >= 2);
    let rendered = new.render();
    assert!(rendered.contains(r#""triage":{"status":"accepted","reason":"fixed in #123"}"#), "{rendered}");
    assert_eq!(Baseline::parse(&rendered, Path::new("b.json")).unwrap(), new);
}

/// The real pipeline, with every evaluation reported `PREFILTER_UNSOUND`.
struct Unsound(PipelineOracle);

impl Oracle for Unsound {
    fn eval(&self, p: &Probe) -> Eval {
        let mut e = self.0.eval(p);
        e.prefilter.push(PrefilterViolation::ScoreDrift { full: e.score, fast: e.score + 1 });
        e
    }
}

/// The real pipeline, panicking on any MUTATED payload of the union seed (the only gate
/// seed with `username`).
struct PanicsOnUnion(PipelineOracle, String);

impl Oracle for PanicsOnUnion {
    fn eval(&self, p: &Probe) -> Eval {
        if p.payload.contains("username") && p.payload != self.1 {
            panic!("injected panic on {:?}", p.payload);
        }
        self.0.eval(p)
    }
}

fn small_gate(seeds: &str) -> (GateConfig, SeedSet, Baseline) {
    let text = format!(
        "module = \"sqli\"\nmaster_seed = 1\nbudget = 30\nmode = \"first-b0\"\npls = [1]\n\
         assumptions = [\"none\", \"mysql\", \"postgres\"]\nseeds = [{seeds}]\n"
    );
    let cfg = GateConfig::parse(&text, Path::new("small.toml")).unwrap();
    let set = cfg.select(&shipped(), Path::new("small.toml")).unwrap();
    let (baseline, _) = gate::update(None, GateParams::of(&cfg, &set, &sqli_mutators()), &[], &Default::default()).unwrap();
    (cfg, set, baseline)
}

/// `PREFILTER_UNSOUND` on any evaluation fails the gate.
#[test]
fn prefilter_unsound_fails_the_gate() {
    let (cfg, set, baseline) = small_gate("\"sqli-seed-union\"");
    let oracles = [(1u8, Unsound(PipelineOracle::new(1)))];
    let g = gate::execute(&cfg, &set, &refs(&oracles), &sqli_mutators(), 2);
    assert!(!g.unsound.is_empty());
    let verdict = gate::compare(&baseline, &g);
    assert!(verdict.failures.iter().any(|f| matches!(f, Failure::PrefilterUnsound(u) if u.pl == 1)), "{verdict:?}");
    let text = gate::render(&verdict, &baseline_file(), &replay_dir());
    assert!(text.contains("PREFILTER_UNSOUND at PL1 on query:id"), "{text}");

    // The same seed on the sound pipeline: no such failure.
    let sound = [(1u8, PipelineOracle::new(1))];
    let g = gate::execute(&cfg, &set, &refs(&sound), &sqli_mutators(), 2);
    assert!(g.unsound.is_empty());
}

/// A panic in a seed's search fails the gate (and the other seeds still run).
#[test]
fn panic_fails_the_gate() {
    let (cfg, set, baseline) = small_gate("\"sqli-seed-union\", \"sqli-seed-tautology\"");
    let seed_payload = set.seeds[0].probe.payload.clone();
    let oracles = [(1u8, PanicsOnUnion(PipelineOracle::new(1), seed_payload))];
    let g = gate::execute(&cfg, &set, &refs(&oracles), &sqli_mutators(), 2);
    assert_eq!(g.panics.len(), 1);
    assert_eq!((g.panics[0].seed_id.as_str(), g.panics[0].pl), ("sqli-seed-union", 1));
    assert_eq!(g.runs[0].runs.iter().map(|r| r.seed_id.as_str()).collect::<Vec<_>>(), ["sqli-seed-tautology"]);
    let verdict = gate::compare(&baseline, &g);
    let text = gate::render(&verdict, &baseline_file(), &replay_dir());
    assert!(text.contains("PANIC in seed sqli-seed-union at PL1: injected panic on"), "{text}");
}

/// The baseline is the UNION of the `baseline_master_seeds` runs: a fingerprint only
/// another master seed's run finds is in it (and the gate, run with master seed 1,
/// still passes on it: `fixture_gate_passes_on_its_baseline`). On the fixture gate: a
/// separate run with master seed 3 finds fingerprints master seed 1 does not, all in the
/// baseline `--update-baseline`'s search built.
#[test]
fn baseline_is_the_union_of_its_master_seeds() {
    let s = setup();
    assert_eq!(s.cfg.master_seed, 1);
    assert!(s.cfg.baseline_master_seeds.contains(&3));
    let mut cfg3 = s.cfg.clone();
    cfg3.master_seed = 3;
    let g3 = fixture_search(&cfg3, &s.gate_set, false);
    let known: BTreeSet<(u8, String)> = fixture_baseline().entries.iter().map(|e| (e.pl, e.fingerprint.clone())).collect();
    let by3 = gated_keys(&g3);
    let by1 = gated_keys(fixture_run());
    let only_by3: Vec<&(u8, String)> = by3.difference(&by1).collect();
    assert!(!only_by3.is_empty(), "master seed 3 finds nothing master seed 1 does not: the test would not bite");
    let missing: Vec<&(u8, String)> = by3.difference(&known).collect();
    assert!(missing.is_empty(), "fingerprints of master seed 3 not in the baseline: {missing:?}");
    eprintln!("{} gated fingerprints found by master seed 3 only, all in the baseline", only_by3.len());
}

/// A stacked query carries the `multi-statement` assumption, derived from the MINIMIZED
/// payload (never from a mutator), and is gated with it.
///
/// M2 famiglia 5 CLOSED the only stacked bypass the gate reached (`;-- ` + LF + `DROP`, a
/// line comment between `;` and the statement): the real gate run and the baseline have no
/// stacked finding any more, asserted explicitly. The derivation is still checked, on the
/// A5 fixture (the pre-famiglia-5 collapse, block comments only), which still has it.
#[test]
fn stacked_findings_assume_multi_statement_and_are_gated() {
    let s = setup();
    assert!(s.cfg.assumptions.iter().any(|a| a == "multi-statement"));
    let g = gate_run();
    let closed: Vec<&Finding> = g.gated.iter().filter(|f| f.assumption == "multi-statement").collect();
    assert!(
        closed.is_empty(),
        "stacked bypasses are back on the real pipeline after famiglia 5: {:?}",
        closed.iter().map(|f| (&f.fingerprint, &f.payload)).collect::<Vec<_>>()
    );
    let in_baseline = s.baseline.entries.iter().filter(|e| e.assumption == "multi-statement").count();
    assert_eq!(in_baseline, 0, "multi-statement entries in the baseline after famiglia 5");

    let mut cfg = s.cfg.clone();
    cfg.seeds = vec!["sqli-seed-stacked".into()];
    let set = cfg.select(&shipped(), &gate_file()).unwrap();
    let a5: Vec<(u8, AblatedOracle)> = cfg
        .pls
        .iter()
        .map(|&pl| (pl, AblatedOracle::new(pl, &sqli_rules(), Some(ablated_rules::collapse_sql_block_comments)).unwrap()))
        .collect();
    let on_a5 = gate::execute(&cfg, &set, &refs(&a5), &sqli_mutators(), gate::default_threads());
    let stacked: Vec<&Finding> = on_a5.gated.iter().filter(|f| f.seed_id == "sqli-seed-stacked").collect();
    assert!(!stacked.is_empty(), "the stacked seed yields no gated finding on the A5 fixture");
    for f in &stacked {
        assert_eq!(f.assumption, "multi-statement", "{} {:?}", f.fingerprint, f.payload);
        assert!(f.backend.contains(&"multi-statement".to_string()), "{:?}", f.backend);
        assert!(f.chain.iter().all(|st| st.backend != "multi-statement"), "{}", f.fingerprint);
    }
    // No mutation step carries it: neither the search's chains nor the shrunk ones.
    let units = g.runs.iter().flat_map(|run| &run.runs);
    for r in units {
        for hit in r.bypasses.iter().chain(&r.out_of_scope) {
            assert!(hit.chain.iter().all(|st| st.backend != Backend::MultiStatement), "{}", r.seed_id);
        }
    }
    for f in &g.findings {
        assert!(f.chain.iter().all(|st| st.backend != "multi-statement"), "{}", f.fingerprint);
    }
}

/// Every baseline entry carries an assumption of the gate set and a fingerprint of its
/// own fields (what `Baseline::parse` checks), and lists its own assumption as seen; its
/// `found_by` agrees with the gate's own run (what master seed 1 finds lists 1). On the
/// committed baseline with the real gate, and on the fixture's with the fixture gate.
#[test]
fn baseline_entries_are_in_the_gate_set() {
    let s = setup();
    for (name, baseline, g) in [("committed", &s.baseline, gate_run()), ("fixture", fixture_baseline(), fixture_run())] {
        for Entry { fingerprint, assumption, assumptions_seen, found_by, .. } in &baseline.entries {
            assert!(s.cfg.assumptions.contains(assumption), "{name} {fingerprint}: {assumption}");
            assert!(assumptions_seen.contains(assumption), "{name} {fingerprint}");
            assert!(!found_by.is_empty() && found_by.windows(2).all(|w| w[0] < w[1]), "{name} {fingerprint}: {found_by:?}");
            assert!(found_by.iter().all(|m| s.cfg.baseline_master_seeds.contains(m)), "{name} {fingerprint}: {found_by:?}");
        }
        for e in &baseline.entries {
            let by1 = g.gated.iter().any(|f| f.pl == e.pl && f.fingerprint == e.fingerprint);
            assert_eq!(by1, e.found_by.contains(&1), "{name} {} found_by {:?}", e.fingerprint, e.found_by);
        }
    }
    assert!(!fixture_baseline().entries.is_empty());
}

/// The committed baseline in the PREVIOUS file format (1: no `format_version`, no
/// `found_by`), with a triage written by hand.
fn as_format_1(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("  \"format_version\": ") {
            continue;
        }
        let line = match line.find(",\"found_by\":[") {
            Some(i) => {
                let end = i + line[i..].find(']').unwrap() + 1;
                format!("{}{}", &line[..i], &line[end..])
            }
            None => line.to_string(),
        };
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// A baseline of another file format: the gate asks to regenerate it (format_version
/// x → y) without running nor comparing, and `--update-baseline` carries each triage
/// over by fingerprint (a triage whose fingerprint is gone is reported as lost).
#[test]
fn old_format_asks_to_regenerate_and_the_update_carries_the_triage() {
    let s = setup();
    let g = fixture_run();
    let baseline = fixture_baseline();
    let survivor = baseline.entries.iter().find(|e| e.found_by.contains(&1)).unwrap().fingerprint.clone();
    let gone = baseline.entries.iter().find(|e| !e.found_by.contains(&1)).unwrap().fingerprint.clone();
    let accepted = Triage { status: TriageStatus::Accepted, reason: "known, see M2".to_string() };
    let text = as_format_1(&fixture_text());
    assert!(!text.contains("found_by") && !text.contains("format_version"));
    let text = add_triage_by_hand(&text, &survivor, r#"{"status": "accepted", "reason": "known, see M2"}"#);
    let text = add_triage_by_hand(&text, &gone, r#"{"status": "open"}"#);
    let old = Baseline::parse(&text, Path::new("old.json")).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(old.format_version, 1);

    let (verdict, run) = gate::check(&old, &s.params, SKELETON_VERSION, || -> GateRun { panic!("the search must not run") });
    assert!(run.is_none());
    assert_eq!(verdict.failures, [Failure::FormatVersion { module: "sqli".into(), baseline: 1, current: FORMAT_VERSION }]);
    let msg = gate::render(&verdict, &baseline_file(), &replay_dir());
    let expected = format!("baseline must be regenerated (format_version 1 → {FORMAT_VERSION})");
    assert!(msg.contains(&expected) && msg.contains(UPDATE_COMMAND) && !msg.contains("NEW bypass"), "{msg}");

    // The update, with only the gate's run (so `gone` is not found): the survivor's
    // triage is carried, `gone`'s is reported lost.
    let (new, summary) = gate::update(Some(&old), s.params.clone(), &g.gated, &g.found_by).unwrap();
    assert_eq!(new.format_version, FORMAT_VERSION);
    let e = new.entries.iter().find(|e| e.fingerprint == survivor).unwrap();
    assert_eq!(e.triage, Some(accepted));
    assert_eq!(summary.kept, 1);
    assert_eq!(summary.lost_triage.len(), 1);
    assert_eq!(summary.lost_triage[0].fingerprint, gone);
    assert_eq!(Baseline::parse(&new.render(), Path::new("b.json")).unwrap(), new);
}

/// An old-format baseline whose triage cannot be read (here: a triaged entry without its
/// fingerprint): the update refuses, and says why, instead of dropping the triage.
#[test]
fn old_format_with_unreadable_triage_refuses_the_update() {
    let s = setup();
    let g = fixture_run();
    let fp = fixture_baseline().entries[0].fingerprint.clone();
    let text = add_triage_by_hand(&as_format_1(&fixture_text()), &fp, r#"{"status": "open"}"#);
    let text = text.replacen(&format!("\"fingerprint\":\"{fp}\""), &format!("\"fp\":\"{fp}\""), 1);
    let old = Baseline::parse(&text, Path::new("old.json")).unwrap_or_else(|e| panic!("{e}"));
    let (verdict, _) = gate::check(&old, &s.params, SKELETON_VERSION, || -> GateRun { panic!("the search must not run") });
    assert_eq!(verdict.failures, [Failure::FormatVersion { module: "sqli".into(), baseline: 1, current: FORMAT_VERSION }]);
    let err = gate::update(Some(&old), s.params.clone(), &g.gated, &g.found_by).unwrap_err();
    assert!(err.contains("cannot be read") && err.contains("has a triage but no `fingerprint`"), "{err}");
    assert!(err.contains("NOT updated"), "{err}");
    // Not JSON at all: not even loadable.
    assert!(Baseline::parse("{ not json", Path::new("old.json")).is_err());
}

/// Lossless transport (fix/f1-s10-transport-guard): every finding of the gate run carries
/// its payload intact on its channel — the guard accepts it and the real request delivers
/// it. Bite: removing the engine-level filter (`search.rs`) brings back S10 + S1 line breaks
/// in cookies / headers and S10 quotes in a multipart name, and this fails. On the real
/// gate's findings and on the fixture gate's (which has some, whatever the real WAF's gaps).
#[test]
fn every_gate_finding_is_transported_intact() {
    use waf_adversarial::transport::check_transported;
    use waf_corpus::{Harness, RECOMMENDED_SEVERITY};
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    assert!(!fixture_run().findings.is_empty());
    for g in [gate_run(), fixture_run()] {
        let lost: Vec<String> = g
            .findings
            .iter()
            .filter_map(|f| check_transported(&harness, &f.channel, &f.payload).err().map(|e| format!("{} PL{}: {e}", f.fingerprint, f.pl)))
            .collect();
        assert!(lost.is_empty(), "{} of {} gate findings are not transported intact:\n{}", lost.len(), g.findings.len(), lost.join("\n"));
    }
}

/// The real gate works with an EMPTY baseline (the state after M2 famiglia 7: the real
/// WAF has no gated SQLi bypass left). With an empty baseline of the committed parameters:
/// the real run passes iff it gates nothing (and the committed baseline is that empty
/// file's twin then), every gate seed is searched at every PL, and the gate still FAILS
/// on what it guards — a new fingerprint, and a gate seed the search cannot start on
/// (`SeedNotSearched`: here the union seed with its payload reduced to `1`, which the WAF
/// lets through at origin). Bite: an empty baseline that disabled the comparison, or a
/// gate that skipped the origin check when there is nothing to compare, fails here.
#[test]
fn real_gate_works_with_an_empty_baseline() {
    let s = setup();
    let (empty, _) = gate::update(None, s.params.clone(), &[], &Default::default()).unwrap();
    let empty = Baseline::parse(&empty.render(), Path::new("empty.json")).unwrap_or_else(|e| panic!("{e}"));
    assert!(empty.entries.is_empty());
    let g = gate_run();
    assert!(g.not_searched.is_empty(), "{:?}", g.not_searched);
    let (verdict, run) = gate::check(&empty, &s.params, SKELETON_VERSION, || g.clone());
    assert!(run.is_some(), "the search runs on an empty baseline");
    let text = gate::render(&verdict, Path::new("empty.json"), &replay_dir());
    assert_eq!(verdict.passed(), g.gated.is_empty(), "{text}");
    assert!(verdict.no_longer_observed.is_empty() && verdict.not_checkable == 0, "{verdict:?}");
    if s.baseline.entries.is_empty() {
        assert!(verdict.passed(), "{text}");
        assert_eq!(s.baseline, empty, "the committed baseline is the empty one");
    }

    // A new fingerprint still fails it (one from the fixture gate's run).
    let mut with_new = g.clone();
    with_new.gated.push(fixture_run().gated[0].clone());
    let verdict = gate::compare(&empty, &with_new);
    assert!(matches!(verdict.failures.as_slice(), [Failure::NewFingerprint(_), ..]), "{verdict:?}");

    // A gate seed not blocked at origin fails it, with nothing to compare.
    let mut set = s.gate_set.clone();
    let union = set.seeds.iter_mut().find(|sd| sd.id == "sqli-seed-union").expect("the union gate seed");
    union.probe.payload = "1".to_string();
    let oracles: Vec<(u8, PipelineOracle)> = s.cfg.pls.iter().map(|&pl| (pl, PipelineOracle::new(pl))).collect();
    let mut cfg = s.cfg.clone();
    cfg.seeds = vec!["sqli-seed-union".into(), "sqli-seed-tautology".into()];
    let set = cfg.select(&set, &gate_file()).unwrap();
    let ns = gate::execute(&cfg, &set, &refs(&oracles), &sqli_mutators(), 2);
    let not_searched: Vec<(&str, u8)> = ns.not_searched.iter().map(|n| (n.seed_id.as_str(), n.pl)).collect();
    assert_eq!(not_searched, [("sqli-seed-union", 1), ("sqli-seed-union", 2), ("sqli-seed-union", 3)]);
    let verdict = gate::compare(&empty, &ns);
    let text = gate::render(&verdict, Path::new("empty.json"), &replay_dir());
    assert!(!verdict.passed(), "{text}");
    assert!(verdict.failures.iter().all(|f| matches!(f, Failure::SeedNotSearched(_))), "{text}");
    assert!(text.contains("gate seed sqli-seed-union NOT SEARCHED at PL1: not blocked at origin (score 0)"), "{text}");
}

/// The XSS gate (PR-6c), in the same test binary: `cargo test` runs both gates.
#[path = "pr_gate/xss.rs"]
mod xss;
