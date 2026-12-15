// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `waf-adversarial` CLI: load the module's seeds, run the hill-climbing search on the
//! real pipeline (full + fast) at each requested PL, shrink every hit and write
//! `report.md`, `findings.jsonl` and `snippets/`; `--replay` one finding; or run the PR
//! gate (`--gate`, `--update-baseline`). See `--help`.

use std::path::Path;
use std::process::ExitCode;

use waf_adversarial::cli::{self, Command, GateOptions, Options, ReplayOptions};
use waf_adversarial::gate::{self, Baseline, GateConfig, GateParams};
use waf_adversarial::mutator::{sqli_mutators, xss_mutators, Mutator};
use waf_adversarial::target::Target;
use waf_adversarial::{
    finding, replay, report, search, seeds, snippet, Finding, Oracle, PipelineOracle, SearchConfig, PIPELINE_ORACLE,
};

/// The oracle label of the CLI's runs, recorded in every finding.
const ORACLE: &str = PIPELINE_ORACLE;

fn main() -> ExitCode {
    match cli::parse(std::env::args().skip(1)) {
        Ok(Command::Help) => {
            print!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::Run(opts)) => run(&opts),
        Ok(Command::Replay(opts)) => replay_one(&opts),
        Ok(Command::Gate(opts)) => run_gate(&opts),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(64)
        }
    }
}

fn write(path: &Path, text: &str) -> Result<(), ExitCode> {
    std::fs::write(path, text).map_err(|e| {
        eprintln!("error: cannot write {}: {e}", path.display());
        ExitCode::from(74)
    })
}

/// Our own snippet files (`<16 hex>.rs`) left by an earlier run in `dir`.
fn stale_snippets(dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.len() == 19 && n.ends_with(".rs") && n[..16].bytes().all(|b| b.is_ascii_hexdigit())
            })
        })
        .collect()
}

/// `--module`: the grammar of the module picks the mutators (PR-6b: `xss` → X1–X7 on the
/// HTML lexer, otherwise the SQLi mutators).
fn run(opts: &Options) -> ExitCode {
    if opts.module == "xss" {
        run_with(opts, &xss_mutators())
    } else {
        run_with(opts, &sqli_mutators())
    }
}

fn run_with<L: Target>(opts: &Options, mutators: &[Box<dyn Mutator<L>>]) -> ExitCode {
    let set = match seeds::load(&opts.seeds_dir, &opts.module) {
        Ok(set) => set,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(65);
        }
    };
    for (id, why) in &set.skipped {
        eprintln!("note: corpus case {id} not imported as a seed: {why}");
    }

    let pipelines: Vec<PipelineOracle> = opts.pls.iter().map(|&pl| PipelineOracle::new(pl)).collect();
    let oracles: Vec<(u8, &dyn Oracle)> = pipelines.iter().map(|o| (o.pl(), o as &dyn Oracle)).collect();
    let cfg = SearchConfig::new(&opts.module, opts.budget).with_mode(opts.mode);
    let run = search::run(&set, &oracles, mutators, &cfg, opts.seed);
    let text = report::render(&run, ORACLE);
    let all = finding::collect(&run, ORACLE);
    let hits = all.len();
    let findings = finding::dedup(all);

    let snippets_dir = opts.out.join("snippets");
    if let Err(e) = std::fs::create_dir_all(&snippets_dir) {
        eprintln!("error: cannot create {}: {e}", snippets_dir.display());
        return ExitCode::from(74);
    }
    for stale in stale_snippets(&snippets_dir) {
        let _ = std::fs::remove_file(stale);
    }
    let report_path = opts.out.join("report.md");
    let findings_path = opts.out.join("findings.jsonl");
    let mut written = Vec::new();
    let result = write(&report_path, &text).and_then(|()| write(&findings_path, &finding::to_jsonl(&findings))).and_then(
        |()| {
            for f in &findings {
                if let Some(code) = snippet::render(f) {
                    write(&snippets_dir.join(snippet::file_name(f)), &code)?;
                    written.push(f.fingerprint.clone());
                }
            }
            Ok(())
        },
    );
    if let Err(code) = result {
        return code;
    }

    let evaluations: u64 = run.runs.iter().map(|r| r.evaluations).sum();
    let shrink_evaluations: u64 = run.runs.iter().flat_map(|r| &r.shrunk).map(|s| s.evaluations).sum();
    let bypassed = run.runs.iter().filter(|r| r.blocked_at_origin() && r.first_bypass().is_some()).count();
    let blocked = run.runs.iter().filter(|r| r.blocked_at_origin()).count();
    println!(
        "{} seed x PL runs ({blocked} blocked at origin), {evaluations} search + {shrink_evaluations} shrink \
         evaluations, {bypassed} with a bypass; {hits} hits -> {} findings by fingerprint ({} snippets); wrote {}, {}",
        run.runs.len(),
        findings.len(),
        written.len(),
        report_path.display(),
        findings_path.display()
    );

    let unsound: Vec<String> = run.prefilter_findings().map(|(r, _)| format!("{} PL{}", r.seed_id, r.pl)).collect();
    if !unsound.is_empty() {
        eprintln!("PREFILTER_UNSOUND on {} evaluation(s): {}", unsound.len(), unsound.join(", "));
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

fn replay_one(opts: &ReplayOptions) -> ExitCode {
    let text = match std::fs::read_to_string(&opts.file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", opts.file.display());
            return ExitCode::from(66);
        }
    };
    let f = match Finding::parse_one(&text) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {}: {e}", opts.file.display());
            return ExitCode::from(65);
        }
    };
    if f.oracle != ORACLE {
        eprintln!("error: finding {} was found on {:?}; --replay re-evaluates on the real pipeline only", f.fingerprint, f.oracle);
        return ExitCode::from(65);
    }
    if !(1..=3).contains(&f.pl) {
        eprintln!("error: finding {}: paranoia level {} is not 1..=3", f.fingerprint, f.pl);
        return ExitCode::from(65);
    }
    let set = match seeds::load(&opts.seeds_dir, &f.module) {
        Ok(set) => set,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(65);
        }
    };
    let oracle = PipelineOracle::new(f.pl);
    // The finding's module picks the grammar it is replayed with.
    let diffs = if f.module == "xss" {
        replay::replay(&f, &set, &oracle, &xss_mutators())
    } else {
        replay::replay(&f, &set, &oracle, &sqli_mutators())
    };
    if diffs.is_empty() {
        println!(
            "OK {} ({} PL{} {} on {}): {:?} replays exactly",
            f.fingerprint, f.module, f.pl, f.class, f.channel_name, f.payload
        );
        ExitCode::SUCCESS
    } else {
        println!("MISMATCH {} ({} PL{}, seed {}):", f.fingerprint, f.module, f.pl, f.seed_id);
        for d in diffs {
            println!("  - {d}");
        }
        ExitCode::from(1)
    }
}

/// `--gate`: the same steps as the `pr_gate` test (`tests/pr_gate.rs`), for every selected
/// gated module in turn (`--module`, or all of [`gate::GATE_MODULES`]). Exit 0 when every
/// selected gate passes (or every selected baseline was written); otherwise the worst
/// exit code of the modules (65 configuration, 1 gate failure).
fn run_gate(opts: &GateOptions) -> ExitCode {
    let mut failed: Option<u8> = None;
    for module in &opts.modules {
        println!("== gate {module}");
        let code = if module == "xss" {
            gate_module(opts, module, &xss_mutators())
        } else {
            gate_module(opts, module, &sqli_mutators())
        };
        if code != 0 {
            failed = Some(failed.map_or(code, |c| c.max(code)));
        }
    }
    failed.map_or(ExitCode::SUCCESS, ExitCode::from)
}

/// One module's gate (or `--update-baseline` of it); the exit code.
fn gate_module<L: Target>(opts: &GateOptions, module: &str, mutators: &[Box<dyn Mutator<L>>]) -> u8 {
    let gate_file = gate::gate_file(&opts.baseline_dir, module).expect("a gated module (checked by the CLI)");
    let setup = GateConfig::load(&gate_file).and_then(|cfg| {
        if cfg.module != module {
            return Err(gate::GateError::Invalid {
                file: gate_file.clone(),
                message: format!("`module` is {:?}, but this file configures the {module:?} gate", cfg.module),
            });
        }
        let set = seeds::load(&opts.seeds_dir, &cfg.module).map_err(gate::GateError::Seeds)?;
        let gate_set = cfg.select(&set, &gate_file)?;
        Ok((cfg, gate_set))
    });
    let (cfg, gate_set) = match setup {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 65;
        }
    };
    let params = GateParams::of(&cfg, &gate_set, mutators);
    let baseline_file = Baseline::path(&opts.baseline_dir, &cfg.module);
    let baseline = match Baseline::load(&baseline_file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 65;
        }
    };
    let pipelines: Vec<PipelineOracle> = cfg.pls.iter().map(|&pl| PipelineOracle::new(pl)).collect();
    let oracles: Vec<(u8, &dyn Oracle)> = pipelines.iter().map(|o| (o.pl(), o as &dyn Oracle)).collect();
    let threads = opts.threads.unwrap_or_else(gate::default_threads);
    // The gate runs its own master seed; the update, every `baseline_master_seeds` one.
    let execute = |for_baseline: bool| {
        let started = std::time::Instant::now();
        let (g, masters) = if for_baseline {
            (gate::execute_baseline(&cfg, &gate_set, &oracles, mutators, threads), &cfg.baseline_master_seeds)
        } else {
            (gate::execute(&cfg, &gate_set, &oracles, mutators, threads), &vec![cfg.master_seed])
        };
        let units = || g.runs.iter().flat_map(|run| &run.runs);
        let evaluations: u64 = units().map(|r| r.evaluations).sum();
        let shrink_evaluations: u64 = units().flat_map(|r| &r.shrunk).map(|s| s.evaluations).sum();
        println!(
            "gate search ({module}): {} seeds x PL{:?} x master seed(s) {masters:?} = {} runs, {evaluations} search + \
             {shrink_evaluations} shrink evaluations, {} findings by fingerprint, {} gated; {threads} thread(s), {:.1} s",
            gate_set.seeds.len(),
            cfg.pls,
            units().count(),
            g.findings.len(),
            g.gated.len(),
            started.elapsed().as_secs_f64()
        );
        g
    };

    if opts.update {
        let g = execute(true);
        if !g.panics.is_empty() || !g.unsound.is_empty() || !g.not_searched.is_empty() {
            let v = gate::Verdict {
                failures: g
                    .panics
                    .iter()
                    .cloned()
                    .map(gate::Failure::Panic)
                    .chain(g.unsound.iter().cloned().map(gate::Failure::PrefilterUnsound))
                    .chain(g.not_searched.iter().cloned().map(gate::Failure::SeedNotSearched))
                    .collect(),
                no_longer_observed: Vec::new(),
                not_checkable: 0,
            };
            eprint!("{}", gate::render(&v, &baseline_file, &opts.out));
            eprintln!("error: baseline NOT updated: fix the panic / PREFILTER_UNSOUND / unsearched gate seed first");
            return 1;
        }
        let (new, summary) = match gate::update(baseline.as_ref(), params, &g.gated, &g.found_by) {
            Ok(u) => u,
            Err(why) => {
                eprintln!("error: {}: {why}", baseline_file.display());
                return 65;
            }
        };
        if write(&baseline_file, &new.render()).is_err() {
            return 74;
        }
        println!(
            "wrote {}: {} entries ({} kept with their triage, {} added, {} removed)",
            baseline_file.display(),
            new.entries.len(),
            summary.kept,
            summary.added.len(),
            summary.removed.len()
        );
        for (pl, fp) in &summary.added {
            println!("  + {fp} PL{pl}");
        }
        for e in &summary.removed {
            let triage = e.triage.as_ref().map_or(String::new(), |t| format!(" (triage {:?}: {})", t.status, t.reason));
            println!("  - {} PL{} {} {} {:?}{triage}", e.fingerprint, e.pl, e.channel_type, e.skeleton, e.payload);
        }
        for t in &summary.lost_triage {
            println!(
                "  - {} PL{} (old file format; its triage {:?}: {} is dropped)",
                t.fingerprint, t.pl, t.triage.status, t.triage.reason
            );
        }
        return 0;
    }

    let Some(baseline) = baseline else {
        eprintln!("error: {} does not exist: create it with `{}`", baseline_file.display(), gate::update_command(module));
        return 65;
    };
    // A skeleton version or parameter change: "regenerate", without running the search.
    let (verdict, _) = gate::check(&baseline, &params, L::SKELETON_VERSION, || execute(false));
    if let Err(e) = gate::write_replay_files(&opts.out, &verdict) {
        eprintln!("error: cannot write the new findings to {}: {e}", opts.out.display());
    }
    print!("{}", gate::render(&verdict, &baseline_file, &opts.out));
    if verdict.passed() {
        0
    } else {
        1
    }
}
