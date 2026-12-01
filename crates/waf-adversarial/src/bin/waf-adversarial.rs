// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `waf-adversarial` CLI: load the module's seeds, run the hill-climbing search on the
//! real pipeline (full + fast) at each requested PL, shrink every hit and write
//! `report.md`, `findings.jsonl` and `snippets/`; or `--replay` one finding. See `--help`.

use std::path::Path;
use std::process::ExitCode;

use waf_adversarial::cli::{self, Command, Options, ReplayOptions};
use waf_adversarial::mutator::sqli_mutators;
use waf_adversarial::{finding, replay, report, search, seeds, snippet, Finding, Oracle, PipelineOracle, SearchConfig};

/// The oracle label of the CLI's runs, recorded in every finding.
const ORACLE: &str = "real pipeline (PipelineOracle, full + fast)";

fn main() -> ExitCode {
    match cli::parse(std::env::args().skip(1)) {
        Ok(Command::Help) => {
            print!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::Run(opts)) => run(&opts),
        Ok(Command::Replay(opts)) => replay_one(&opts),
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

fn run(opts: &Options) -> ExitCode {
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
    let run = search::run(&set, &oracles, &sqli_mutators(), &cfg, opts.seed);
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
    let diffs = replay::replay(&f, &set, &PipelineOracle::new(f.pl), &sqli_mutators());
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
