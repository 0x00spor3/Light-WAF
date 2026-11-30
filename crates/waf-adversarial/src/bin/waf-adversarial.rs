// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `waf-adversarial` CLI (PR-2 skeleton): load the module's seeds, evaluate each once
//! through the real pipeline (full + fast) and report B0 / B1 / BLOCKED at the C2
//! threshold. The search itself arrives in PR-4. See `--help`.

use std::process::ExitCode;

use waf_adversarial::cli::{self, Command};
use waf_adversarial::{seeds, Oracle, PipelineOracle};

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

    let oracle = PipelineOracle::new(opts.pl);
    let evals: Vec<_> = set
        .seeds
        .iter()
        .map(|seed| (seed.min_pl <= opts.pl).then(|| oracle.eval(&seed.probe)))
        .collect();
    let rows: Vec<_> = set.seeds.iter().zip(&evals).map(|(seed, eval)| (seed, eval.as_ref())).collect();
    let table = cli::seed_table(&opts, &rows);
    print!("{table}");

    if let Err(e) = std::fs::create_dir_all(&opts.out)
        .and_then(|()| std::fs::write(opts.out.join("seeds.txt"), &table))
    {
        eprintln!("error: cannot write {}: {e}", opts.out.join("seeds.txt").display());
        return ExitCode::from(74);
    }

    let unsound: Vec<&str> = rows
        .iter()
        .filter(|(_, e)| e.is_some_and(|e| e.prefilter_unsound()))
        .map(|(seed, _)| seed.id.as_str())
        .collect();
    if !unsound.is_empty() {
        eprintln!("PREFILTER_UNSOUND on {} seed(s): {}", unsound.len(), unsound.join(", "));
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
