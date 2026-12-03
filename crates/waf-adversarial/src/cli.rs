// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Command line of the `waf-adversarial` binary: hand-parsed (no `clap`,
//! `ARCHITECTURE.md` P2), with explicit errors for unknown, repeated or malformed
//! arguments. Lives in the library so it is unit-testable.

use std::path::PathBuf;

use crate::search::Mode;

pub const USAGE: &str = "\
waf-adversarial — offline adversarial payload search over the corpus harness (F1)

USAGE:
    waf-adversarial --module <name> --pl <1|2|3|all> --seed <u64> --budget <n> --out <dir>
                    [--mode <b0|b1|exhaustive>] [--k <n>] [--seeds <dir>]
    waf-adversarial --replay <file> [--seeds <dir>]
    waf-adversarial --gate [--module <name>] [--update-baseline] [--baseline <dir>] [--seeds <dir>]
                    [--out <dir>] [--threads <n>]
    waf-adversarial --help

OPTIONS:
    --module <name>   target module; supported: sqli, xss (with --gate: run that module's gate
                      only; without, --gate runs every gated module: sqli, xss)
    --pl <1|2|3|all>  paranoia level(s) the pipeline runs at (all = 1, 2 and 3; PL4 = PL3)
    --seed <u64>      master seed of the search (decimal or 0x-hex): every seed x PL gets
                      its own PRNG stream derived from it, so a run replays exactly
    --budget <n>      candidate evaluations per seed and per PL, > 0 (a counter, never time)
    --out <dir>       output directory (created if missing); writes <dir>/report.md,
                      <dir>/findings.jsonl and <dir>/snippets/<fingerprint>.rs
    --mode <m>        when a seed's search stops [default: b0]:
                        b0          at the first B0 (no rule fires)
                        b1          at the first B0 or B1 (fires, below T)
                        exhaustive  after --k distinct bypasses
    --k <n>           bypasses to collect per seed in exhaustive mode, > 0 [default: 8]
    --seeds <dir>     seed directory [default: the crate's seeds/]
    --replay <file>   re-execute ONE finding (a findings.jsonl line, or a file holding one) from
                      its seed and check payload, class, score, rules and fingerprint; exit 0
                      when everything coincides, 1 with the differences otherwise
    --gate            run the PR gate (what the `pr_gate` test runs), module by module: the
                      fixed search of the module's gate file (<baseline>/gate.toml for sqli,
                      <baseline>/gate-xss.toml for xss) over its seeds, compared with
                      <baseline>/<module>.json; exit 0 when every selected gate passes, 1
                      when one fails (new fingerprint, PREFILTER_UNSOUND, panic, gate seed
                      not searched, baseline to regenerate)
    --update-baseline with --gate: rewrite <baseline>/<module>.json of the SELECTED module(s)
                      only (all without --module) from this run instead (triage fields of
                      surviving fingerprints are kept; vanished ones are listed)
    --baseline <dir>  gate directory [default: the crate's baseline/]
    --threads <n>     gate worker threads, > 0 [default: available parallelism]; the
                      result does not depend on it
                      (--out with --gate: where new findings are written for --replay
                      [default: <temp dir>/waf-adversarial-gate])
    -h, --help        print this help

Every seed (seeds/*.toml + the corpus Triggers of the module) is first evaluated unmutated
through the real pipeline (full + fast) at the C2 threshold; seeds not blocked there are
reported apart. Blocked seeds are searched by hill climbing over mutation chains; every
hit is then shrunk (mutation chain, then tokens) and fingerprinted.
Exit code 2 when an evaluation exposes a PREFILTER_UNSOUND fast-path divergence.
";

/// Modules the CLI accepts in this PR.
pub const SUPPORTED_MODULES: &[&str] = &["sqli", "xss"];

/// Default `--k` of the exhaustive mode.
pub const DEFAULT_K: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub module: String,
    /// Paranoia levels to run, ascending.
    pub pls: Vec<u8>,
    /// Master seed of the search.
    pub seed: u64,
    /// Candidate evaluations per seed and per PL.
    pub budget: u64,
    pub mode: Mode,
    pub out: PathBuf,
    pub seeds_dir: PathBuf,
}

/// `--replay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayOptions {
    pub file: PathBuf,
    pub seeds_dir: PathBuf,
}

/// `--gate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateOptions {
    /// Rewrite the baseline instead of judging against it.
    pub update: bool,
    /// The gated modules to run (and to update), in [`crate::gate::GATE_MODULES`] order:
    /// every one without `--module`.
    pub modules: Vec<String>,
    /// Holds the gate files and `<module>.json`.
    pub baseline_dir: PathBuf,
    pub seeds_dir: PathBuf,
    /// Where new findings are written for `--replay`.
    pub out: PathBuf,
    /// `None` = available parallelism.
    pub threads: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(Options),
    Replay(ReplayOptions),
    Gate(GateOptions),
    Help,
}

/// Parse the arguments AFTER the program name. Accepts `--flag value` and `--flag=value`.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let (mut module, mut pl, mut seed, mut budget, mut out, mut seeds_dir, mut mode, mut k) =
        (None, None, None, None, None, None, None, None);
    let mut replay = None;
    let (mut baseline, mut threads) = (None, None);
    let (mut gate, mut update) = (false, false);
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        // The two flags without a value.
        let switch = match arg.as_str() {
            "--gate" => Some(&mut gate),
            "--update-baseline" => Some(&mut update),
            _ => None,
        };
        if let Some(flag) = switch {
            if *flag {
                return Err(format!("{arg} given more than once"));
            }
            *flag = true;
            continue;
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
            "--mode" => &mut mode,
            "--k" => &mut k,
            "--replay" => &mut replay,
            "--baseline" => &mut baseline,
            "--threads" => &mut threads,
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

    if update && !gate {
        return Err("--update-baseline only applies to --gate".to_string());
    }
    if !gate {
        if let Some(flag) = [("--baseline", &baseline), ("--threads", &threads)].iter().find(|(_, v)| v.is_some()) {
            return Err(format!("{} only applies to --gate", flag.0));
        }
    }
    if gate {
        let run_flags = [("--pl", &pl), ("--seed", &seed), ("--budget", &budget)];
        let more = [("--mode", &mode), ("--k", &k), ("--replay", &replay)];
        if let Some((flag, _)) = run_flags.iter().chain(more.iter()).find(|(_, v)| v.is_some()) {
            return Err(format!(
                "{flag} does not apply to --gate: the gate's parameters are in the module's gate file in <baseline>/"
            ));
        }
        let gated: Vec<&str> = crate::gate::GATE_MODULES.iter().map(|(m, _)| *m).collect();
        let modules = match module {
            None => gated.iter().map(|m| m.to_string()).collect(),
            Some(m) if gated.contains(&m.as_str()) => vec![m],
            Some(m) => return Err(format!("--module {m:?} has no gate (gated modules: {gated:?})")),
        };
        let threads = match threads {
            None => None,
            Some(raw) => match raw.parse::<usize>() {
                Ok(n) if n > 0 => Some(n),
                _ => return Err(format!("--threads must be a positive integer, got {raw:?}")),
            },
        };
        return Ok(Command::Gate(GateOptions {
            update,
            modules,
            baseline_dir: baseline.map(PathBuf::from).unwrap_or_else(crate::gate::default_baseline_dir),
            seeds_dir: seeds_dir.map(PathBuf::from).unwrap_or_else(default_seeds_dir),
            out: out.map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir().join("waf-adversarial-gate")),
            threads,
        }));
    }
    if let Some(file) = replay {
        let run_flags = [("--module", &module), ("--pl", &pl), ("--seed", &seed), ("--budget", &budget)];
        let more = [("--out", &out), ("--mode", &mode), ("--k", &k)];
        if let Some((flag, _)) = run_flags.iter().chain(more.iter()).find(|(_, v)| v.is_some()) {
            return Err(format!("--replay takes only --seeds; {flag} belongs to a search run"));
        }
        let seeds_dir = seeds_dir.map(PathBuf::from).unwrap_or_else(default_seeds_dir);
        return Ok(Command::Replay(ReplayOptions { file: PathBuf::from(file), seeds_dir }));
    }
    let required = |v: Option<String>, flag: &str| v.ok_or_else(|| format!("missing required {flag} (see --help)"));
    let module = required(module, "--module")?;
    if !SUPPORTED_MODULES.contains(&module.as_str()) {
        return Err(format!("--module {module:?} is not supported (supported: {SUPPORTED_MODULES:?})"));
    }
    let pl_raw = required(pl, "--pl")?;
    let pls = match pl_raw.as_str() {
        "1" => vec![1],
        "2" => vec![2],
        "3" => vec![3],
        "all" => vec![1, 2, 3],
        _ => return Err(format!("--pl must be 1, 2, 3 or all, got {pl_raw:?}")),
    };
    let seed_raw = required(seed, "--seed")?;
    let seed = parse_u64(&seed_raw).ok_or_else(|| format!("--seed must be a u64 (decimal or 0x-hex), got {seed_raw:?}"))?;
    let budget_raw = required(budget, "--budget")?;
    let budget = match budget_raw.parse::<u64>() {
        Ok(n) if n > 0 => n,
        _ => return Err(format!("--budget must be a positive integer, got {budget_raw:?}")),
    };
    let k = match k {
        None => None,
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if n > 0 => Some(n),
            _ => return Err(format!("--k must be a positive integer, got {raw:?}")),
        },
    };
    let mode = match mode.as_deref() {
        None | Some("b0") => Mode::FirstB0,
        Some("b1") => Mode::FirstB1,
        Some("exhaustive") => Mode::Exhaustive { k: k.unwrap_or(DEFAULT_K) },
        Some(other) => return Err(format!("--mode must be b0, b1 or exhaustive, got {other:?}")),
    };
    if k.is_some() && !matches!(mode, Mode::Exhaustive { .. }) {
        return Err("--k only applies to --mode exhaustive".to_string());
    }
    let out = PathBuf::from(required(out, "--out")?);
    let seeds_dir = seeds_dir.map(PathBuf::from).unwrap_or_else(default_seeds_dir);
    Ok(Command::Run(Options { module, pls, seed, budget, mode, out, seeds_dir }))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const FULL: &[&str] = &["--module", "sqli", "--pl", "2", "--seed", "0x2a", "--budget", "10", "--out", "o"];

    fn with(extra: &[&str]) -> Vec<String> {
        let mut v = FULL.to_vec();
        v.extend_from_slice(extra);
        args(&v)
    }

    #[test]
    fn parses_full_command_both_forms() {
        let Command::Run(o) = parse(args(FULL)).unwrap() else { panic!("expected Run") };
        assert_eq!((o.module.as_str(), o.pls.as_slice(), o.seed, o.budget), ("sqli", &[2u8][..], 42, 10));
        assert_eq!(o.mode, Mode::FirstB0);
        assert_eq!(o.out, PathBuf::from("o"));
        assert_eq!(o.seeds_dir, default_seeds_dir());
        let inline = args(&["--module=sqli", "--pl=3", "--seed=7", "--budget=1", "--out=x", "--seeds=s"]);
        let Command::Run(o) = parse(inline).unwrap() else { panic!("expected Run") };
        assert_eq!((o.pls.as_slice(), o.seed, o.seeds_dir), (&[3u8][..], 7, PathBuf::from("s")));
    }

    #[test]
    fn all_pls_and_modes() {
        let mode = |extra: &[&str]| match parse(with(extra)).unwrap() {
            Command::Run(o) => o.mode,
            Command::Help | Command::Replay(_) | Command::Gate(_) => panic!("expected Run"),
        };
        let mut all = FULL.to_vec();
        all[3] = "all";
        let Command::Run(o) = parse(args(&all)).unwrap() else { panic!("expected Run") };
        assert_eq!(o.pls, vec![1, 2, 3]);
        assert_eq!(mode(&["--mode", "b1"]), Mode::FirstB1);
        assert_eq!(mode(&["--mode", "exhaustive"]), Mode::Exhaustive { k: DEFAULT_K });
        assert_eq!(mode(&["--mode=exhaustive", "--k=3"]), Mode::Exhaustive { k: 3 });
    }

    #[test]
    fn replay_command() {
        let Command::Replay(o) = parse(args(&["--replay", "f.jsonl"])).unwrap() else { panic!("expected Replay") };
        assert_eq!((o.file, o.seeds_dir), (PathBuf::from("f.jsonl"), default_seeds_dir()));
        let Command::Replay(o) = parse(args(&["--seeds=s", "--replay=x"])).unwrap() else { panic!("expected Replay") };
        assert_eq!(o.seeds_dir, PathBuf::from("s"));
        let err = parse(args(&["--replay", "f", "--pl", "1"])).unwrap_err();
        assert!(err.contains("--replay takes only --seeds; --pl"), "{err}");
    }

    #[test]
    fn gate_command() {
        let Command::Gate(o) = parse(args(&["--gate"])).unwrap() else { panic!("expected Gate") };
        assert!(!o.update);
        assert_eq!(o.modules, ["sqli", "xss"], "every gated module by default");
        assert_eq!((o.baseline_dir, o.seeds_dir, o.threads), (crate::gate::default_baseline_dir(), default_seeds_dir(), None));
        let Command::Gate(o) =
            parse(args(&["--update-baseline", "--gate", "--baseline=b", "--threads", "3", "--out", "o"])).unwrap()
        else {
            panic!("expected Gate")
        };
        assert_eq!((o.update, o.baseline_dir, o.threads, o.out), (true, PathBuf::from("b"), Some(3), PathBuf::from("o")));
        let err = |v: &[&str]| parse(args(v)).unwrap_err();
        assert!(err(&["--update-baseline"]).contains("only applies to --gate"));
        assert!(err(&["--gate", "--gate"]).contains("more than once"));
        assert!(err(&["--gate", "--budget", "5"]).contains("--budget does not apply to --gate"));
        // PR-6c: --module selects one gate (and the update applies to it only).
        let Command::Gate(o) = parse(args(&["--gate", "--module", "xss", "--update-baseline"])).unwrap() else {
            panic!("expected Gate")
        };
        assert_eq!((o.modules.as_slice(), o.update), (&["xss".to_string()][..], true));
        assert!(err(&["--gate", "--module", "ssrf"]).contains("--module \"ssrf\" has no gate"));
        assert!(err(&["--gate", "--threads", "0"]).contains("--threads must be a positive integer"));
        assert!(err(&["--replay", "f", "--threads", "2"]).contains("--threads only applies to --gate"));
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
        assert!(err(&bad_pl).contains("--pl must be 1, 2, 3 or all"));
        let mut bad_module = FULL.to_vec();
        bad_module[1] = "ssrf";
        assert!(err(&bad_module).contains("not supported"));
        // PR-6b: xss is a supported module.
        let mut xss = FULL.to_vec();
        xss[1] = "xss";
        match parse(args(&xss)).unwrap() {
            Command::Run(o) => assert_eq!(o.module, "xss"),
            other => panic!("{other:?}"),
        }
        let mut bad_budget = FULL.to_vec();
        bad_budget[7] = "0";
        assert!(err(&bad_budget).contains("--budget must be a positive integer"));
        let mut bad_seed = FULL.to_vec();
        bad_seed[5] = "-1";
        assert!(err(&bad_seed).contains("--seed must be a u64"));
        let err_with = |extra: &[&str]| parse(with(extra)).unwrap_err();
        assert!(err_with(&["--mode", "greedy"]).contains("--mode must be b0, b1 or exhaustive"));
        assert!(err_with(&["--mode", "exhaustive", "--k", "0"]).contains("--k must be a positive integer"));
        assert!(err_with(&["--k", "3"]).contains("--k only applies to --mode exhaustive"));
    }
}
