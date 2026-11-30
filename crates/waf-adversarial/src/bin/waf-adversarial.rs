// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `waf-adversarial` CLI: load the module's seeds, run the hill-climbing search on the
//! real pipeline (full + fast) at each requested PL and write `report.md`. See `--help`.

use std::process::ExitCode;

use waf_adversarial::cli::{self, Command};
use waf_adversarial::mutator::sqli_mutators;
use waf_adversarial::{report, search, seeds, Oracle, PipelineOracle, SearchConfig};

fn main() -> ExitCode {
    let opts = match cli::parse(std::env::args().skip(1)) {
        Ok(Command::Help) => {
            print!("{}", cli::USAGE);
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run(opts)) => opts,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(64);
        }
    };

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
    let text = report::render(&run, "real pipeline (PipelineOracle, full + fast)");

    let path = opts.out.join("report.md");
    if let Err(e) = std::fs::create_dir_all(&opts.out).and_then(|()| std::fs::write(&path, &text)) {
        eprintln!("error: cannot write {}: {e}", path.display());
        return ExitCode::from(74);
    }
    let evaluations: u64 = run.runs.iter().map(|r| r.evaluations).sum();
    let bypassed = run.runs.iter().filter(|r| r.blocked_at_origin() && r.first_bypass().is_some()).count();
    let blocked = run.runs.iter().filter(|r| r.blocked_at_origin()).count();
    println!(
        "{} seed x PL runs ({blocked} blocked at origin), {evaluations} evaluations, {bypassed} with a bypass; wrote {}",
        run.runs.len(),
        path.display()
    );

    let unsound: Vec<String> = run.prefilter_findings().map(|(r, _)| format!("{} PL{}", r.seed_id, r.pl)).collect();
    if !unsound.is_empty() {
        eprintln!("PREFILTER_UNSOUND on {} evaluation(s): {}", unsound.len(), unsound.join(", "));
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
