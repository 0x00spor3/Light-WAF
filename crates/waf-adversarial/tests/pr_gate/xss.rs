// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The XSS PR gate (PR-6c) and the tests that make it bite: the twin of the SQLi gate of
//! `pr_gate.rs`, with its own gate file (`baseline/gate-xss.toml`), baseline
//! (`baseline/xss.json`) and skeleton version (`XSS_SKELETON_VERSION`). Part of the
//! `pr_gate` test binary, so `cargo test` runs both gates. The XSS gate's search runs ONCE
//! per test binary (`OnceLock`).
//!
//! **The A13 fixture gate (M2 XSS-APPTAG).** Since M2 XSS-APPTAG the real XSS gate finds no
//! gated fingerprint and `xss.json` is empty, so the tests of the gate's MECHANICS (a new
//! fingerprint fails, the triage survives an update, the setup filter on a gated finding,
//! the transport of baseline entries) run on the FIXTURE gate, as the SQLi ones do on A8:
//! the committed `gate-xss.toml` and gate seeds, on the A13 fixture (`xss-event-handler` and
//! `xss-javascript-proto` before M2 XSS-APPTAG: the `app-tag` gap open again), with a
//! baseline built in memory the way `--update-baseline` builds it. The real gate
//! (`xss_pr_gate`) stays on the real WAF, with its empty baseline.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use waf_adversarial::gate::{
    self, default_baseline_dir, gate_file, update_command, Baseline, Failure, GateConfig, GateError, GateParams, GateRun,
    Triage, TriageStatus, UPDATE_COMMAND,
};
use waf_adversarial::html_target::XSS_SKELETON_VERSION;
use waf_adversarial::mutator::{strips_controls_conflict, xss_mutators, Html, Lang};
use waf_adversarial::seeds::{self, SeedSet};
use waf_adversarial::transport::check_transported;
use waf_adversarial::{
    replay, AblatedOracle, Channel, Eval, Finding, MultipartPart, Oracle, PipelineOracle, Probe, SKELETON_VERSION,
};
use waf_corpus::{Harness, RECOMMENDED_SEVERITY};

use super::{ablated_rules, add_triage_by_hand, refs, replay_dir, Unsound};

fn xss_gate_file() -> PathBuf {
    gate_file(&default_baseline_dir(), "xss").expect("xss is a gated module")
}

fn xss_baseline_file() -> PathBuf {
    Baseline::path(&default_baseline_dir(), "xss")
}

fn shipped_xss() -> SeedSet {
    seeds::load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/seeds")), "xss").expect("shipped seeds load")
}

struct Setup {
    cfg: GateConfig,
    gate_set: SeedSet,
    params: GateParams,
    baseline: Baseline,
}

fn setup() -> Setup {
    let cfg = GateConfig::load(&xss_gate_file()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cfg.module, "xss");
    let gate_set = cfg.select(&shipped_xss(), &xss_gate_file()).unwrap_or_else(|e| panic!("{e}"));
    let params = GateParams::of(&cfg, &gate_set, &xss_mutators());
    let baseline = Baseline::load(&xss_baseline_file())
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("{} is missing: create it with `{}`", xss_baseline_file().display(), update_command("xss")));
    Setup { cfg, gate_set, params, baseline }
}

fn search(cfg: &GateConfig, gate_set: &SeedSet, threads: usize) -> GateRun<Html> {
    let started = Instant::now();
    let oracles: Vec<(u8, PipelineOracle)> = cfg.pls.iter().map(|&pl| (pl, PipelineOracle::new(pl))).collect();
    let g = gate::execute(cfg, gate_set, &refs(&oracles), &xss_mutators(), threads);
    let units = || g.runs.iter().flat_map(|run| &run.runs);
    let evaluations: u64 = units().map(|r| r.evaluations).sum();
    let shrink: u64 = units().flat_map(|r| &r.shrunk).map(|s| s.evaluations).sum();
    eprintln!(
        "pr_gate xss search (master seed {}): {} runs, {evaluations} search + {shrink} shrink evaluations, {} gated \
         fingerprints, {threads} thread(s), {:.2} s",
        cfg.master_seed,
        units().count(),
        g.gated.len(),
        started.elapsed().as_secs_f64()
    );
    g
}

fn gate_run() -> &'static GateRun<Html> {
    static RUN: OnceLock<GateRun<Html>> = OnceLock::new();
    RUN.get_or_init(|| {
        let s = setup();
        search(&s.cfg, &s.gate_set, gate::default_threads())
    })
}

fn committed_text() -> String {
    std::fs::read_to_string(xss_baseline_file()).unwrap().replace("\r\n", "\n")
}

// ── the A13 fixture gate ────────────────────────────────────────────────────────

/// The A13 fixture at `pl`: the current `xss` table with `xss-event-handler` and
/// `xss-javascript-proto` before M2 XSS-APPTAG, entity variants on (as the module).
fn fixture_oracle(pl: u8) -> AblatedOracle {
    AblatedOracle::new_xss(pl, &ablated_rules::table_a13(), true).unwrap()
}

/// The XSS gate's search of `cfg` (one master seed, or `--update-baseline`'s union with
/// `baseline`) on the A13 fixture.
fn fixture_search(cfg: &GateConfig, gate_set: &SeedSet, baseline: bool) -> GateRun<Html> {
    let oracles: Vec<(u8, AblatedOracle)> = cfg.pls.iter().map(|&pl| (pl, fixture_oracle(pl))).collect();
    let threads = gate::default_threads();
    if baseline {
        gate::execute_baseline(cfg, gate_set, &refs(&oracles), &xss_mutators(), threads)
    } else {
        gate::execute(cfg, gate_set, &refs(&oracles), &xss_mutators(), threads)
    }
}

/// The committed XSS gate's run (its master seed) on the fixture, once per test binary.
fn fixture_run() -> &'static GateRun<Html> {
    static RUN: OnceLock<GateRun<Html>> = OnceLock::new();
    RUN.get_or_init(|| {
        let s = setup();
        let g = fixture_search(&s.cfg, &s.gate_set, false);
        assert!(g.gated.len() >= 3, "the A13 fixture gate finds {} gated fingerprints: it has no gap open", g.gated.len());
        g
    })
}

/// What `--update-baseline` would write for the committed XSS gate parameters on the
/// fixture (the union of every `baseline_master_seeds` run), once per test binary.
fn fixture_baseline() -> &'static Baseline {
    static BASELINE: OnceLock<Baseline> = OnceLock::new();
    BASELINE.get_or_init(|| {
        let s = setup();
        let g = fixture_search(&s.cfg, &s.gate_set, true);
        let (b, _) = gate::update(None, s.params.clone(), &g.gated, &g.found_by).unwrap();
        Baseline::parse(&b.render(), Path::new("fixture-xss.json")).unwrap_or_else(|e| panic!("{e}"))
    })
}

/// The XSS fixture gate passes on its own baseline (what the tests below start from), and
/// every fixture finding is `app-tag`: the gap A13 reopens.
#[test]
fn xss_fixture_gate_passes_on_its_baseline() {
    let s = setup();
    let (verdict, _) = gate::check(fixture_baseline(), &s.params, XSS_SKELETON_VERSION, || fixture_run().clone());
    assert!(verdict.passed(), "{}", gate::render(&verdict, Path::new("fixture-xss.json"), &replay_dir()));
    assert!(verdict.no_longer_observed.is_empty(), "{:?}", verdict.no_longer_observed);
    for e in &fixture_baseline().entries {
        assert_eq!(e.trigger_setup.as_deref(), Some("app-tag"), "{}", e.fingerprint);
    }
}

/// THE XSS gate.
#[test]
fn xss_pr_gate() {
    let s = setup();
    let (verdict, _) = gate::check(&s.baseline, &s.params, XSS_SKELETON_VERSION, || gate_run().clone());
    gate::write_replay_files(&replay_dir(), &verdict).expect("write the new findings");
    let text = gate::render(&verdict, &xss_baseline_file(), &replay_dir());
    eprint!("{text}");
    assert!(verdict.passed(), "{text}");
}

/// `xss.json` is in the canonical form `--update-baseline` writes, carries the XSS
/// skeleton version, and its parameters are the gate file's.
#[test]
fn xss_committed_baseline_is_canonical() {
    let s = setup();
    let text = committed_text();
    let b = Baseline::parse(&text, &xss_baseline_file()).unwrap();
    assert_eq!(b.skeleton_version, XSS_SKELETON_VERSION);
    assert_eq!(b.params, s.params);
    let is_entry = |l: &&str| l.trim_start().starts_with("{\"fingerprint\"");
    let frame = |t: &str| t.lines().filter(|l| !is_entry(l)).map(str::to_string).collect::<Vec<_>>();
    assert_eq!(frame(&text), frame(&b.render()));
    assert_eq!(text.lines().filter(is_entry).count(), b.entries.len());
    assert!(text.ends_with("]\n}\n"));
}

/// Bite of the XSS gate: removing an entry the run produces fails it with the full
/// message (fingerprint, PL, channel, skeleton, minimized payload, `--replay` and the
/// XSS `--update-baseline`), and the replay file replays exactly with the XSS grammar. On
/// the A13 fixture gate.
#[test]
fn xss_removing_a_baseline_entry_fails_the_gate() {
    let g = fixture_run();
    let baseline = fixture_baseline();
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
    assert_eq!(new.len(), 1);
    let f = new[0];
    assert_eq!((f.pl, f.fingerprint.as_str()), (removed.pl, removed.fingerprint.as_str()));

    let dir = replay_dir().join("bite-xss");
    gate::write_replay_files(&dir, &verdict).unwrap();
    let text = gate::render(&verdict, &xss_baseline_file(), &dir);
    let replay_path = gate::replay_file(&dir, f);
    for needle in [
        "gate FAILED".to_string(),
        format!("NEW bypass fingerprint {} (xss PL{}", f.fingerprint, f.pl),
        format!("channel:    {} ({})", f.channel_type, f.channel_name),
        format!("skeleton:   {}", f.skeleton),
        format!("payload:    {:?}", f.payload),
        format!("{} {}", gate::REPLAY_COMMAND, replay_path.display()),
        update_command("xss"),
        "PRE-EXISTING bypass".to_string(),
    ] {
        assert!(text.contains(&needle), "missing {needle:?} in:\n{text}");
    }
    let written = Finding::parse_one(&std::fs::read_to_string(&replay_path).unwrap()).unwrap();
    let diffs = replay::replay(&written, &shipped_xss(), &fixture_oracle(written.pl), &xss_mutators());
    assert!(diffs.is_empty(), "{diffs:?}");
}

/// The SQLi gate's preflight on its committed baseline, with the CURRENT SQLi constants.
fn sqli_preflight() -> Option<Failure> {
    let dir = default_baseline_dir();
    let file = gate_file(&dir, "sqli").unwrap();
    let cfg = GateConfig::load(&file).unwrap();
    let set = seeds::load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/seeds")), "sqli").unwrap();
    let params = GateParams::of(&cfg, &cfg.select(&set, &file).unwrap(), &waf_adversarial::mutator::sqli_mutators());
    let baseline = Baseline::load(&Baseline::path(&dir, "sqli")).unwrap().unwrap();
    gate::preflight(&baseline, &params, SKELETON_VERSION)
}

/// `XSS_SKELETON_VERSION` bumped: the XSS gate says "regenerate" naming THAT constant and
/// the XSS-only update command, without running; the SQLi gate is untouched (its
/// preflight still passes, and a SQLi baseline is checked against SQLi's version).
#[test]
fn xss_skeleton_version_bump_asks_to_regenerate_xss_only() {
    let s = setup();
    let next = XSS_SKELETON_VERSION + 1;
    let (verdict, run) = gate::check(&s.baseline, &s.params, next, || -> GateRun<Html> { panic!("the search must not run") });
    assert!(run.is_none());
    assert_eq!(verdict.failures, [Failure::SkeletonVersion { module: "xss".into(), baseline: XSS_SKELETON_VERSION, current: next }]);
    let text = gate::render(&verdict, &xss_baseline_file(), &replay_dir());
    assert!(text.contains(&format!("baseline must be regenerated (XSS_SKELETON_VERSION {XSS_SKELETON_VERSION} → {next})")), "{text}");
    assert!(text.contains(&update_command("xss")) && !text.contains("NEW bypass"), "{text}");
    assert_eq!(sqli_preflight(), None, "the SQLi gate must not be affected");
    assert_eq!(gate::skeleton_version_of("sqli"), Some(SKELETON_VERSION));
    assert_eq!(gate::skeleton_version_of("xss"), Some(XSS_SKELETON_VERSION));
}

/// XSS gate parameters changed (budget, the trigger filter, a seed's definition): the XSS
/// "regenerate" error naming what changed, without running; the SQLi gate untouched.
#[test]
fn xss_changed_parameters_ask_to_regenerate_xss_only() {
    let s = setup();
    let regenerate = |params: &GateParams| {
        let (verdict, run) = gate::check(&s.baseline, params, XSS_SKELETON_VERSION, || -> GateRun<Html> {
            panic!("the search must not run")
        });
        assert!(run.is_none());
        let [Failure::ParamsChanged { module, differences }] = verdict.failures.as_slice() else {
            panic!("expected one ParamsChanged, got {:?}", verdict.failures)
        };
        assert_eq!(module, "xss");
        let text = gate::render(&verdict, &xss_baseline_file(), &replay_dir());
        assert!(text.contains("baseline must be regenerated (gate parameters changed: "), "{text}");
        assert!(text.contains("gate-xss.toml") && text.contains(&update_command("xss")), "{text}");
        differences.clone()
    };
    let mut cfg = s.cfg.clone();
    cfg.budget = 1000;
    assert_eq!(regenerate(&GateParams::of(&cfg, &s.gate_set, &xss_mutators())), ["budget: 2000 → 1000"]);
    let mut cfg = s.cfg.clone();
    cfg.setups = Some(vec!["complete".into()]);
    assert_eq!(regenerate(&GateParams::of(&cfg, &s.gate_set, &xss_mutators())), [r#"setups: ["complete","app-tag"] → ["complete"]"#]);
    let mut edited = s.gate_set.clone();
    edited.seeds[0].probe.payload.push(' ');
    let d = regenerate(&GateParams::of(&s.cfg, &edited, &xss_mutators()));
    assert!(d.len() == 1 && d[0].starts_with("seed_definitions: "), "{d:?}");
    assert_eq!(sqli_preflight(), None, "the SQLi gate must not be affected");
}

/// An unknown seed id in the XSS gate file is an explicit error; the trigger dimensions
/// are required for XSS, refused for SQLi, and validated.
#[test]
fn xss_unknown_gate_seed_is_an_error() {
    let toml = |module: &str, seeds: &str, extra: &str| {
        format!(
            "module = \"{module}\"\nmaster_seed = 1\nbudget = 10\nmode = \"first-b0\"\npls = [1]\n\
             assumptions = [\"none\"]\nseeds = [{seeds}]\n{extra}"
        )
    };
    let dims = "setups = [\"complete\"]\ninteractions = [\"none\"]\n";
    let file = Path::new("gate-xss.toml");
    let cfg = GateConfig::parse(&toml("xss", "\"xss-seed-eh-body-onpageshow\", \"xss-no-such-seed\"", dims), file).unwrap();
    let err = cfg.select(&shipped_xss(), file).unwrap_err();
    assert_eq!(err, GateError::UnknownSeed { file: file.into(), id: "xss-no-such-seed".into(), module: "xss".into() });
    let msg = err.to_string();
    assert!(msg.contains("gate seed \"xss-no-such-seed\" does not exist") && msg.contains(&update_command("xss")), "{msg}");
    // A SQLi id in the XSS gate: unknown to it too.
    let cfg = GateConfig::parse(&toml("xss", "\"sqli-seed-union\"", dims), file).unwrap();
    assert!(matches!(cfg.select(&shipped_xss(), file), Err(GateError::UnknownSeed { .. })));

    let bad = |module: &str, extra: &str| GateConfig::parse(&toml(module, "\"a\"", extra), file).unwrap_err().to_string();
    assert!(bad("xss", "").contains("needs `setups` and `interactions`"));
    assert!(bad("xss", "setups = [\"complete\"]\n").contains("needs `setups` and `interactions`"));
    assert!(bad("sqli", dims).contains("do not apply to module \"sqli\""));
    assert!(bad("xss", "setups = [\"done\"]\ninteractions = [\"none\"]\n").contains("unknown value \"done\" in `setups`"));
    assert!(bad("xss", "setups = [\"complete\"]\ninteractions = []\n").contains("`interactions` is empty"));
    assert!(bad("xss", "setups = [\"missing\", \"missing\"]\ninteractions = [\"none\"]\n").contains("lists a value twice"));
}

/// The gate filter: a finding with setup `missing`, or with assumption `legacy-browser`,
/// stays out of the gate and of the baseline and never fails the gate — on the real run,
/// and on edited copies of a gated finding of the A13 fixture gate (the real run has none
/// since M2 XSS-APPTAG). Bite: dropping the setup filter of `GateConfig::judges` lets the
/// edited `missing` copy in.
///
/// M2 family 3b CLOSED the `none` + `missing` findings this run used to have: they were all
/// X1 `fill-name` (a filler attribute before a handler whose setup is not in the payload,
/// e.g. `xss-f3-gt-inside-quoted-value`). The run now has none, and the test says so
/// explicitly; a `none` + `missing` finding coming back is a new bypass family to triage.
#[test]
fn xss_gate_filter_keeps_missing_setup_and_legacy_browser_out() {
    let s = setup();
    let g = gate_run();
    let gated: BTreeSet<(u8, &str)> = g.gated.iter().map(|f| (f.pl, f.fingerprint.as_str())).collect();
    let known: BTreeSet<(u8, &str)> = s.baseline.entries.iter().map(|e| (e.pl, e.fingerprint.as_str())).collect();
    let missing: Vec<&Finding> =
        g.findings.iter().filter(|f| f.assumption == "none" && f.trigger_setup.as_deref() == Some("missing")).collect();
    assert!(
        missing.is_empty(),
        "`none` + `missing` findings are back after family 3b closed fill-name: {:?}",
        missing.iter().map(|f| (&f.fingerprint, f.pl, &f.skeleton)).collect::<Vec<_>>()
    );
    for f in &missing {
        assert!(!gated.contains(&(f.pl, f.fingerprint.as_str())), "{} gated", f.fingerprint);
        assert!(!known.contains(&(f.pl, f.fingerprint.as_str())), "{} in the baseline", f.fingerprint);
    }
    for f in g.findings.iter().filter(|f| f.assumption == "legacy-browser") {
        assert!(!gated.contains(&(f.pl, f.fingerprint.as_str())), "{} gated", f.fingerprint);
    }
    // Edited copies of a gated finding: only the edited dimension changes the verdict.
    let f = fixture_run().gated.first().expect("the fixture gate run has gated findings");
    assert!(s.cfg.judges(f));
    let with = |edit: &dyn Fn(&mut Finding)| {
        let mut c = f.clone();
        edit(&mut c);
        s.cfg.judges(&c)
    };
    assert!(!with(&|c| c.trigger_setup = Some("missing".into())));
    assert!(!with(&|c| c.assumption = "legacy-browser".into()));
    assert!(!with(&|c| c.assumption = "app-strips-markup".into()));
    assert!(!with(&|c| c.trigger_setup = None));
    assert!(with(&|c| c.trigger_setup = Some("app-tag".into())));
    // Interaction recorded, not filtered: all three enter.
    for i in ["none", "user-gesture", "navigation"] {
        assert!(with(&|c| c.interaction = Some(i.into())), "{i}");
    }
    // The committed baseline, and the fixture's, hold only what the gate judges.
    for e in s.baseline.entries.iter().chain(&fixture_baseline().entries) {
        assert_eq!(e.assumption, "none", "{}", e.fingerprint);
        assert!(matches!(e.trigger_setup.as_deref(), Some("complete" | "app-tag")), "{}: {:?}", e.fingerprint, e.trigger_setup);
        assert!(e.interaction.is_some(), "{}", e.fingerprint);
    }
}

/// A small XSS gate over `seeds`, with an empty baseline.
fn small_gate(seeds: &str) -> (GateConfig, SeedSet, Baseline) {
    small_gate_at(seeds, 1)
}

/// [`small_gate`] at one PL.
fn small_gate_at(seeds: &str, pl: u8) -> (GateConfig, SeedSet, Baseline) {
    let text = format!(
        "module = \"xss\"\nmaster_seed = 1\nbudget = 30\nmode = \"first-b0\"\npls = [{pl}]\nassumptions = [\"none\"]\n\
         setups = [\"complete\", \"app-tag\"]\ninteractions = [\"none\", \"user-gesture\", \"navigation\"]\n\
         seeds = [{seeds}]\n"
    );
    let cfg = GateConfig::parse(&text, Path::new("small-xss.toml")).unwrap();
    let set = cfg.select(&shipped_xss(), Path::new("small-xss.toml")).unwrap();
    let (baseline, _) = gate::update(None, GateParams::of(&cfg, &set, &xss_mutators()), &[], &Default::default()).unwrap();
    assert_eq!(baseline.skeleton_version, XSS_SKELETON_VERSION);
    (cfg, set, baseline)
}

/// The real pipeline, panicking on any MUTATED payload of `xss-seed-eh-img-onerror-fetch`
/// (the only seed below with `onerror`).
struct PanicsOnImg(PipelineOracle, String);

impl Oracle for PanicsOnImg {
    fn eval(&self, p: &Probe) -> Eval {
        if p.payload.contains("fetch(name)") && p.payload != self.1 {
            panic!("injected panic on {:?}", p.payload);
        }
        self.0.eval(p)
    }
}

/// `PREFILTER_UNSOUND` on any evaluation, and a panic in a seed's search, fail the XSS
/// gate too.
#[test]
fn xss_prefilter_unsound_and_panic_fail_the_gate() {
    let (cfg, set, baseline) = small_gate("\"xss-seed-eh-body-onpageshow\"");
    let oracles = [(1u8, Unsound(PipelineOracle::new(1)))];
    let g = gate::execute(&cfg, &set, &refs(&oracles), &xss_mutators(), 2);
    let verdict = gate::compare(&baseline, &g);
    assert!(verdict.failures.iter().any(|f| matches!(f, Failure::PrefilterUnsound(u) if u.pl == 1)), "{verdict:?}");
    assert!(gate::render(&verdict, &xss_baseline_file(), &replay_dir()).contains("PREFILTER_UNSOUND at PL1 on query:id"));

    let (cfg, set, baseline) = small_gate("\"xss-seed-eh-img-onerror-fetch\", \"xss-seed-svg-set-onbegin\"");
    let seed_payload = set.seeds[0].probe.payload.clone();
    let oracles = [(1u8, PanicsOnImg(PipelineOracle::new(1), seed_payload))];
    let g = gate::execute(&cfg, &set, &refs(&oracles), &xss_mutators(), 2);
    assert_eq!(g.panics.len(), 1);
    assert_eq!((g.panics[0].seed_id.as_str(), g.panics[0].pl), ("xss-seed-eh-img-onerror-fetch", 1));
    let verdict = gate::compare(&baseline, &g);
    let text = gate::render(&verdict, &xss_baseline_file(), &replay_dir());
    assert!(!verdict.passed() && text.contains("PANIC in seed xss-seed-eh-img-onerror-fetch at PL1: injected panic on"), "{text}");
}

/// A gate seed the search does not start on fails the gate: `xss-dangerous-tag-query`
/// (`min_pl` 2) is not blocked at origin at PL2 (score 3, below T). Bite: without the
/// check, a detection change that lets a covered seed through would leave it silently
/// unsearched.
#[test]
fn xss_gate_seed_not_blocked_at_origin_fails_the_gate() {
    let (cfg, set, baseline) = small_gate_at("\"xss-dangerous-tag-query\", \"xss-seed-eh-body-onpageshow\"", 2);
    let oracles = [(2u8, PipelineOracle::new(2))];
    let g = gate::execute(&cfg, &set, &refs(&oracles), &xss_mutators(), 2);
    assert_eq!(g.not_searched.len(), 1, "{:?}", g.not_searched);
    assert_eq!((g.not_searched[0].seed_id.as_str(), g.not_searched[0].pl), ("xss-dangerous-tag-query", 2));
    let verdict = gate::compare(&baseline, &g);
    let text = gate::render(&verdict, &xss_baseline_file(), &replay_dir());
    assert!(!verdict.passed(), "{text}");
    assert!(text.contains("gate seed xss-dangerous-tag-query NOT SEARCHED at PL2: not blocked at origin (score 3)"), "{text}");
    // The committed gates: every seed searched at every PL.
    assert!(gate_run().not_searched.is_empty(), "{:?}", gate_run().not_searched);
}

/// `--update-baseline` keeps the triage of the XSS fingerprints that survive. On the A13
/// fixture gate.
#[test]
fn xss_update_keeps_the_triage() {
    let s = setup();
    let g = fixture_run();
    let found: BTreeSet<(u8, String)> = g.gated.iter().map(|f| (f.pl, f.fingerprint.clone())).collect();
    let fp =
        fixture_baseline().entries.iter().find(|e| found.contains(&(e.pl, e.fingerprint.clone()))).unwrap().fingerprint.clone();
    let text = add_triage_by_hand(&fixture_baseline().render(), &fp, r#"{"status": "accepted", "reason": "app-tag: see M2"}"#);
    let parsed = Baseline::parse(&text, Path::new("xss.json")).unwrap_or_else(|e| panic!("{e}"));
    let (new, summary) = gate::update(Some(&parsed), s.params.clone(), &g.gated, &g.found_by).unwrap();
    let accepted = Triage { status: TriageStatus::Accepted, reason: "app-tag: see M2".into() };
    assert_eq!(new.entries.iter().find(|e| e.fingerprint == fp).and_then(|e| e.triage.clone()), Some(accepted));
    assert!(summary.kept >= 1);
    assert_eq!(new.skeleton_version, XSS_SKELETON_VERSION);
    assert_eq!(Baseline::parse(&new.render(), Path::new("xss.json")).unwrap(), new);
}

/// The XSS gate run is the same on 1 and on N threads: every seed × PL run, the findings,
/// and the baseline an update would write, byte for byte.
#[test]
fn xss_gate_run_is_identical_on_1_and_n_threads() {
    let s = setup();
    let one = search(&s.cfg, &s.gate_set, 1);
    let many = gate_run();
    assert_eq!(one.runs.len(), many.runs.len());
    for (a, b) in one.runs.iter().zip(&many.runs) {
        assert_eq!(a.runs, b.runs);
    }
    assert_eq!(waf_adversarial::finding::to_jsonl(&one.findings), waf_adversarial::finding::to_jsonl(&many.findings));
    let render = |g: &GateRun<Html>| gate::update(None, s.params.clone(), &g.gated, &g.found_by).unwrap().0.render();
    assert_eq!(render(&one), render(many));
}

/// A representative channel of a channel TYPE (a baseline entry keeps the type only).
fn channel_of_type(ct: &str) -> Channel {
    let mp = |part| Channel::Multipart { field: "f".into(), filename: None, value: "v".into(), part };
    match ct {
        "query" => Channel::query("id"),
        "form" => Channel::Form { name: "id".into() },
        "json" => Channel::Json { path: vec!["a".into(), "b".into()] },
        "cookie" => Channel::Cookie { name: "id".into() },
        "header" => Channel::header("x-adv"),
        "multipart-name" => mp(MultipartPart::Name),
        "multipart-filename" => mp(MultipartPart::Filename),
        "multipart-value" => mp(MultipartPart::Value),
        other => panic!("unknown channel type {other:?}"),
    }
}

/// The transport guard holds for the XSS gate: every finding of the gate run and every
/// entry of `xss.json` is carried intact by its channel, and so is every finding and
/// baseline entry of the A13 fixture gate (the real baseline is empty since M2
/// XSS-APPTAG); and no finding pairs an X4 control separator with X6's control marker
/// (PR-6c exclusion).
#[test]
fn xss_gate_findings_and_baseline_are_transported_intact() {
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    let g = gate_run();
    let fixture = fixture_run();
    let mut lost: Vec<String> = g
        .findings
        .iter()
        .chain(&fixture.findings)
        .filter_map(|f| check_transported(&harness, &f.channel, &f.payload).err().map(|e| format!("{} PL{}: {e}", f.fingerprint, f.pl)))
        .collect();
    let s = setup();
    lost.extend(s.baseline.entries.iter().chain(&fixture_baseline().entries).filter_map(|e| {
        check_transported(&harness, &channel_of_type(&e.channel_type), &e.payload)
            .err()
            .map(|why| format!("entry {} PL{}: {why}", e.fingerprint, e.pl))
    }));
    assert!(!g.findings.is_empty() && !fixture.findings.is_empty() && !fixture_baseline().entries.is_empty());
    assert!(lost.is_empty(), "not transported intact:\n{}", lost.join("\n"));
    for f in g.findings.iter().chain(&fixture.findings) {
        assert!(!strips_controls_conflict(&Html::lex_auto(&f.payload).1), "{} {:?}", f.fingerprint, f.payload);
    }
    // The XSS command differs from the SQLi one only by the module.
    assert!(update_command("xss").starts_with(UPDATE_COMMAND));
}
