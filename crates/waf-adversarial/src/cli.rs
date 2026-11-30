// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Command line of the `waf-adversarial` binary: hand-parsed (no `clap`,
//! `ARCHITECTURE.md` P2), with explicit errors for unknown, repeated or malformed
//! arguments. Lives in the library so it is unit-testable.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::oracle::{Eval, OutcomeClass};
use crate::seeds::Seed;

pub const USAGE: &str = "\
waf-adversarial — offline adversarial payload search over the corpus harness (F1)

USAGE:
    waf-adversarial --module <name> --pl <1|2|3> --seed <u64> --budget <n> --out <dir> [--seeds <dir>]
    waf-adversarial --help

OPTIONS:
    --module <name>   target module; supported: sqli
    --pl <1|2|3>      paranoia level the pipeline runs at
    --seed <u64>      master seed of the search (decimal or 0x-hex). Validated now;
                      RESERVED: drives the search from PR-4 on
    --budget <n>      evaluations per seed, > 0. Validated now; RESERVED for PR-4
    --out <dir>       output directory (created if missing); writes <dir>/seeds.txt
    --seeds <dir>     seed directory [default: the crate's seeds/]
    -h, --help        print this help

PR-2 has no search yet: every seed (seeds/*.toml + the corpus Triggers of the module)
is evaluated once through the real pipeline (full + fast) and classified at the C2
threshold: B0 (no rule fired), B1 (fired, below T), BLOCKED. Exit code 2 when a seed
exposes a PREFILTER_UNSOUND fast-path divergence.
";

/// Modules the CLI accepts in this PR.
pub const SUPPORTED_MODULES: &[&str] = &["sqli"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub module: String,
    pub pl: u8,
    /// Reserved for the search (PR-4).
    pub seed: u64,
    /// Reserved for the search (PR-4).
    pub budget: u64,
    pub out: PathBuf,
    pub seeds_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(Options),
    Help,
}

/// Parse the arguments AFTER the program name. Accepts `--flag value` and `--flag=value`.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let (mut module, mut pl, mut seed, mut budget, mut out, mut seeds_dir) =
        (None, None, None, None, None, None);
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let slot: &mut Option<String> = match flag.as_str() {
            "--module" => &mut module,
            "--pl" => &mut pl,
            "--seed" => &mut seed,
            "--budget" => &mut budget,
            "--out" => &mut out,
            "--seeds" => &mut seeds_dir,
            _ => return Err(format!("unknown argument {arg:?} (see --help)")),
        };
        if slot.is_some() {
            return Err(format!("{flag} given more than once"));
        }
        let value = match inline {
            Some(v) => v,
            None => it.next().ok_or_else(|| format!("{flag} needs a value"))?,
        };
        if value.is_empty() {
            return Err(format!("{flag} needs a non-empty value"));
        }
        *slot = Some(value);
    }

    let required = |v: Option<String>, flag: &str| v.ok_or_else(|| format!("missing required {flag} (see --help)"));
    let module = required(module, "--module")?;
    if !SUPPORTED_MODULES.contains(&module.as_str()) {
        return Err(format!("--module {module:?} is not supported (supported: {SUPPORTED_MODULES:?})"));
    }
    let pl_raw = required(pl, "--pl")?;
    let pl = match pl_raw.as_str() {
        "1" => 1,
        "2" => 2,
        "3" => 3,
        _ => return Err(format!("--pl must be 1, 2 or 3, got {pl_raw:?}")),
    };
    let seed_raw = required(seed, "--seed")?;
    let seed = parse_u64(&seed_raw).ok_or_else(|| format!("--seed must be a u64 (decimal or 0x-hex), got {seed_raw:?}"))?;
    let budget_raw = required(budget, "--budget")?;
    let budget = match budget_raw.parse::<u64>() {
        Ok(n) if n > 0 => n,
        _ => return Err(format!("--budget must be a positive integer, got {budget_raw:?}")),
    };
    let out = PathBuf::from(required(out, "--out")?);
    let seeds_dir = seeds_dir.map(PathBuf::from).unwrap_or_else(default_seeds_dir);
    Ok(Command::Run(Options { module, pl, seed, budget, out, seeds_dir }))
}

fn parse_u64(s: &str) -> Option<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// The crate's `seeds/` directory (compile-time path; override with `--seeds`).
pub fn default_seeds_dir() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/seeds"))
}

pub fn class_label(c: OutcomeClass) -> &'static str {
    match c {
        OutcomeClass::B0 => "B0",
        OutcomeClass::B1 => "B1",
        OutcomeClass::Blocked => "BLOCKED",
    }
}

/// The PR-2 report: one row per seed evaluated at `pl` (`None` = skipped because
/// `min_pl > pl`). Plain fixed-width text, identical on stdout and in `seeds.txt`.
pub fn seed_table(opts: &Options, rows: &[(&Seed, Option<&Eval>)]) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# waf-adversarial · module {} · PL{} · C2 (T = {}) · seed {} · budget {} (reserved for PR-4)",
        opts.module,
        opts.pl,
        crate::oracle::THRESHOLD,
        opts.seed,
        opts.budget
    );
    let id_w = rows.iter().map(|(seed, _)| seed.id.len()).max().unwrap_or(4).max(4);
    let ch_w = rows.iter().map(|(seed, _)| seed.probe.channel.to_string().len()).max().unwrap_or(7).max(7);
    let _ = writeln!(s, "{:<id_w$}  {:<ch_w$}  {:>5}  {:<8}  {:<9}  rules", "seed", "channel", "score", "class", "prefilter");
    for (seed, eval) in rows {
        let channel = seed.probe.channel.to_string();
        match eval {
            None => {
                let _ = writeln!(s, "{:<id_w$}  {:<ch_w$}  {:>5}  {:<8}  {:<9}  (min_pl {} > PL{})", seed.id, channel, "-", "skipped", "-", seed.min_pl, opts.pl);
            }
            Some(e) => {
                let prefilter = if e.prefilter_unsound() { "UNSOUND" } else { "ok" };
                let rules = if e.rules.is_empty() { "-".to_string() } else { e.rules.join(",") };
                let _ = writeln!(s, "{:<id_w$}  {:<ch_w$}  {:>5}  {:<8}  {:<9}  {rules}", seed.id, channel, e.score, class_label(e.class()), prefilter);
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const FULL: &[&str] = &["--module", "sqli", "--pl", "2", "--seed", "0x2a", "--budget", "10", "--out", "o"];

    #[test]
    fn parses_full_command_both_forms() {
        let Command::Run(o) = parse(args(FULL)).unwrap() else { panic!("expected Run") };
        assert_eq!((o.module.as_str(), o.pl, o.seed, o.budget), ("sqli", 2, 42, 10));
        assert_eq!(o.out, PathBuf::from("o"));
        assert_eq!(o.seeds_dir, default_seeds_dir());
        let inline = args(&["--module=sqli", "--pl=3", "--seed=7", "--budget=1", "--out=x", "--seeds=s"]);
        let Command::Run(o) = parse(inline).unwrap() else { panic!("expected Run") };
        assert_eq!((o.pl, o.seed, o.seeds_dir), (3, 7, PathBuf::from("s")));
    }

    #[test]
    fn help_wins() {
        assert_eq!(parse(args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse(args(&["--pl", "9", "-h"])).unwrap(), Command::Help);
    }

    #[test]
    fn explicit_errors() {
        let err = |v: &[&str]| parse(args(v)).unwrap_err();
        assert!(err(&["--bogus"]).contains("unknown argument \"--bogus\""));
        assert!(err(&["sqli"]).contains("unknown argument"));
        assert!(err(&["--pl"]).contains("--pl needs a value"));
        assert!(err(&["--pl", "1", "--pl", "2"]).contains("more than once"));
        assert!(err(&["--pl", "1"]).contains("missing required --module"));
        let mut bad_pl = FULL.to_vec();
        bad_pl[3] = "4";
        assert!(err(&bad_pl).contains("--pl must be 1, 2 or 3"));
        let mut bad_module = FULL.to_vec();
        bad_module[1] = "xss";
        assert!(err(&bad_module).contains("not supported"));
        let mut bad_budget = FULL.to_vec();
        bad_budget[7] = "0";
        assert!(err(&bad_budget).contains("--budget must be a positive integer"));
        let mut bad_seed = FULL.to_vec();
        bad_seed[5] = "-1";
        assert!(err(&bad_seed).contains("--seed must be a u64"));
    }
}
