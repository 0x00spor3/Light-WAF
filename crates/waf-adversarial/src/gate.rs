// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The PR gate (plan §2.8, PR-5b; per module since PR-6c): a fixed, small search over a
//! FIXED list of seeds whose in-scope findings must all be known to a committed baseline.
//!
//! - One gate per module ([`GATE_MODULES`]): its own configuration file and its own
//!   baseline (`baseline/gate.toml` + `sqli.json`, `baseline/gate-xss.toml` + `xss.json`),
//!   each with its own parameters and the skeleton version of ITS grammar
//!   ([`skeleton_version_of`]), so changing one module's file or skeleton asks to
//!   regenerate only that module's baseline.
//! - The module's gate file ([`GateConfig`]) lists the gate's seed ids explicitly (the
//!   loader imports every corpus `Triggers` case, so using that list would let a new
//!   corpus case change the gate), the master seed, the budget per seed and PL, the
//!   search mode, the PLs, the backend assumptions the gate judges and the master seeds
//!   the baseline is generated from. An id that does not exist any more is an error
//!   ([`GateError::UnknownSeed`]), never a skipped seed.
//! - The gate runs with ONE master seed; [`update`] records the UNION of the fingerprints
//!   of every `baseline_master_seeds` run ([`execute_baseline`]), so a neutral change
//!   that moves the gate's trajectory lands, more often, on a fingerprint some other
//!   master seed already reached (fewer spurious "new" fingerprints, PR-5b noise study).
//! - `baseline/<module>.json` ([`Baseline`]) records its own [`FORMAT_VERSION`] and the
//!   [`SKELETON_VERSION`] it was generated with, the gate parameters ([`GateParams`], with a fingerprint over them
//!   and the gate seeds' definitions) and one [`Entry`] per finding fingerprint, with an
//!   optional human [`Triage`]. One entry per line, sorted: an update is a reviewable
//!   diff. `triage` is the only field a human edits: everything else is covered by a
//!   fingerprint [`Baseline::parse`] checks.
//! - [`execute`] runs the search on the gate seeds (on threads, with a result identical
//!   to the sequential one, [`crate::search::run_parallel`]), watching EVERY oracle
//!   evaluation — search and shrinking — for `PREFILTER_UNSOUND`.
//! - [`preflight`] refuses to compare fingerprints when the baseline was generated with
//!   another skeleton version or other gate parameters (the comparison would report N
//!   false new bypasses); [`compare`] then fails on a fingerprint the baseline does not
//!   have, on `PREFILTER_UNSOUND` and on a panic. A baseline fingerprint that is no
//!   longer found does NOT fail (a fix, or a change of trajectory): it is listed, when
//!   the gate's master seed is among the ones that found it ([`Entry::found_by`]);
//!   the others are only counted (this gate cannot tell).
//! - [`update`] regenerates the entries, keeping the triage of the fingerprints that
//!   survive and listing the ones that disappear; from a baseline of another
//!   [`FORMAT_VERSION`] it carries the triage over by fingerprint when the old file can
//!   still be read tolerantly, and refuses otherwise.
//!
//! The gate judges the SCORE view (B0 / B1, B1-incidental included: the WAF's real
//! decision at T); the module view stays in the report. Only in-scope findings whose
//! assumption is in the gate set — and, for XSS, whose trigger setup and interaction are
//! in the configured sets ([`GateConfig::judges`]) — enter the gate and the baseline;
//! out-of-scope surfaces and the rest stay in the report (plan §2.8).
//!
//! Every gate seed must also be SEARCHED at every gate PL from its `min_pl`: a gate seed
//! not blocked at origin (or excluded by the transport guard) fails the gate
//! ([`Failure::SeedNotSearched`]). A gate seed with no bypass today guards a covered
//! family only through this: a detection regression that lets the unmutated seed through
//! would otherwise make the seed silently unsearched (PR-6c).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::finding::{self, assumption_strength, fingerprint_at, Finding};
use crate::html_target::XSS_SKELETON_VERSION;
use crate::mutator::{registry_fingerprint, Mutator};
use crate::oracle::{Eval, Oracle, PIPELINE_ORACLE};
use crate::prng::fnv1a64;
use crate::probe::Probe;
use crate::search::{run_parallel, Mode, Run, SearchConfig, UnitPanic};
use crate::seeds::{SeedError, SeedSet};
use crate::skeleton::SKELETON_VERSION;
use crate::target::Target;

/// The version of the baseline file's own format. 1: PR-5b round 2 (no
/// `format_version` field, no `found_by`); 2: `format_version`, `found_by`.
pub const FORMAT_VERSION: u32 = 2;

/// The command that regenerates the baseline (quoted in every message that needs it).
pub const UPDATE_COMMAND: &str = "cargo run -p waf-adversarial -- --gate --update-baseline";

/// The command that replays one finding file.
pub const REPLAY_COMMAND: &str = "cargo run -p waf-adversarial -- --replay";

/// The gated modules and their configuration file in the baseline directory, in the
/// order `--gate` runs them. SQLi keeps PR-5b's `gate.toml` (byte-identical, so its
/// parameters are untouched); a module's file names only that module, so editing one
/// never changes another's parameters.
pub const GATE_MODULES: &[(&str, &str)] = &[("sqli", "gate.toml"), ("xss", "gate-xss.toml")];

/// The gate configuration file of `module` in `dir` (`None`: not a gated module).
pub fn gate_file(dir: &Path, module: &str) -> Option<PathBuf> {
    GATE_MODULES.iter().find(|(m, _)| *m == module).map(|(_, f)| dir.join(f))
}

/// The skeleton version of `module`'s grammar (`None`: not a gated module): SQLi
/// [`SKELETON_VERSION`], XSS [`XSS_SKELETON_VERSION`].
pub fn skeleton_version_of(module: &str) -> Option<u32> {
    match module {
        "sqli" => Some(SKELETON_VERSION),
        "xss" => Some(XSS_SKELETON_VERSION),
        _ => None,
    }
}

/// The name of `module`'s skeleton-version constant, as messages quote it.
pub fn skeleton_constant(module: &str) -> &'static str {
    match module {
        "xss" => "XSS_SKELETON_VERSION",
        _ => "SKELETON_VERSION",
    }
}

/// The command that regenerates `module`'s baseline only ([`UPDATE_COMMAND`] with
/// `--module`).
pub fn update_command(module: &str) -> String {
    format!("{UPDATE_COMMAND} --module {module}")
}

/// Trigger setups a gate may judge (XSS; [`crate::target::SetupState`]).
pub const SETUPS: &[&str] = &["complete", "app-tag", "missing"];

/// Interactions a gate may judge (XSS; [`crate::mutator::Interaction`]).
pub const INTERACTIONS: &[&str] = &["none", "user-gesture", "navigation"];

/// The crate's `baseline/` directory (compile-time path; the CLI overrides it with
/// `--baseline`).
pub fn default_baseline_dir() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/baseline"))
}

/// Why the gate could not be set up (configuration, seeds, baseline file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    Io { file: PathBuf, message: String },
    /// TOML / JSON syntax, missing or unknown field, wrong type.
    Parse { file: PathBuf, message: String },
    /// A field is present but its value is not acceptable.
    Invalid { file: PathBuf, message: String },
    /// `gate.toml` names a seed that the loader does not produce (any more).
    UnknownSeed { file: PathBuf, id: String, module: String },
    Seeds(SeedError),
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::Io { file, message } => write!(f, "{}: cannot read: {message}", file.display()),
            GateError::Parse { file, message } => write!(f, "{}: {message}", file.display()),
            GateError::Invalid { file, message } => write!(f, "{}: {message}", file.display()),
            GateError::UnknownSeed { file, id, module } => write!(
                f,
                "{}: gate seed {id:?} does not exist (not in seeds/*.toml, not a `{module}` corpus Triggers \
                 case): restore it or replace it in the list (the gate never skips a seed silently; changing \
                 the list changes the gate parameters, so the baseline must then be regenerated with `{}`)",
                file.display(),
                update_command(module)
            ),
            GateError::Seeds(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for GateError {}

// ── gate.toml ────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateFile {
    module: String,
    master_seed: u64,
    #[serde(default)]
    baseline_master_seeds: Option<Vec<u64>>,
    budget: u64,
    mode: String,
    #[serde(default)]
    k: Option<usize>,
    pls: Vec<u8>,
    assumptions: Vec<String>,
    #[serde(default)]
    setups: Option<Vec<String>>,
    #[serde(default)]
    interactions: Option<Vec<String>>,
    seeds: Vec<String>,
}

/// The gate's parameters, as read from the module's gate file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateConfig {
    pub module: String,
    /// The master seed the gate runs with.
    pub master_seed: u64,
    /// The master seeds `--update-baseline` runs, in order (the baseline is the union
    /// of their fingerprints); distinct, containing `master_seed`. Default:
    /// `[master_seed]`.
    pub baseline_master_seeds: Vec<u64>,
    /// Candidate evaluations per seed and per PL.
    pub budget: u64,
    pub mode: Mode,
    /// Ascending, distinct, each 1..=3.
    pub pls: Vec<u8>,
    /// The backend assumptions the gate judges, weakest first.
    pub assumptions: Vec<String>,
    /// XSS only (required there, refused for SQLi, whose findings have no trigger): the
    /// trigger setups the gate judges, in [`SETUPS`] order.
    pub setups: Option<Vec<String>>,
    /// XSS only: the interactions the gate judges, in [`INTERACTIONS`] order.
    pub interactions: Option<Vec<String>>,
    /// The gate's seed ids, in the file's order (= the run's load order).
    pub seeds: Vec<String>,
}

/// `values` checked against `known` (each known, none twice, not empty) and put in
/// `known`'s order.
fn ordered(name: &str, values: &[String], known: &[&str]) -> Result<Vec<String>, String> {
    if values.is_empty() {
        return Err(format!("`{name}` is empty: the gate would judge nothing"));
    }
    if let Some(v) = values.iter().find(|v| !known.contains(&v.as_str())) {
        return Err(format!("unknown value {v:?} in `{name}` (known: {known:?})"));
    }
    let out: Vec<String> = known.iter().filter(|k| values.iter().any(|v| v == *k)).map(|k| k.to_string()).collect();
    if out.len() != values.len() {
        return Err(format!("`{name}` lists a value twice"));
    }
    Ok(out)
}

impl GateConfig {
    /// Parse `gate.toml`'s text (`file` only names it in errors).
    pub fn parse(text: &str, file: &Path) -> Result<Self, GateError> {
        let g: GateFile = toml::from_str(text)
            .map_err(|e| GateError::Parse { file: file.to_path_buf(), message: e.to_string().trim_end().to_string() })?;
        let invalid = |message: String| GateError::Invalid { file: file.to_path_buf(), message };
        if !crate::cli::SUPPORTED_MODULES.contains(&g.module.as_str()) {
            return Err(invalid(format!("`module` {:?} is not supported ({:?})", g.module, crate::cli::SUPPORTED_MODULES)));
        }
        if g.budget == 0 {
            return Err(invalid("`budget` must be > 0".into()));
        }
        let mode = match (g.mode.as_str(), g.k) {
            ("first-b0", None) => Mode::FirstB0,
            ("first-b1", None) => Mode::FirstB1,
            ("exhaustive", Some(k)) if k > 0 => Mode::Exhaustive { k },
            ("exhaustive", _) => return Err(invalid("`mode = \"exhaustive\"` needs `k` > 0".into())),
            ("first-b0" | "first-b1", Some(_)) => return Err(invalid("`k` only applies to mode \"exhaustive\"".into())),
            (other, _) => {
                return Err(invalid(format!("`mode` must be \"first-b0\", \"first-b1\" or \"exhaustive\", got {other:?}")))
            }
        };
        if g.pls.is_empty() || g.pls.iter().any(|pl| !(1..=3).contains(pl)) || g.pls.windows(2).any(|w| w[0] >= w[1]) {
            return Err(invalid(format!("`pls` must be ascending, distinct and within 1..=3, got {:?}", g.pls)));
        }
        if g.assumptions.is_empty() {
            return Err(invalid("`assumptions` is empty: the gate would judge nothing".into()));
        }
        if let Some(a) = g.assumptions.iter().find(|a| assumption_strength(a) == u8::MAX) {
            return Err(invalid(format!("unknown assumption {a:?} in `assumptions`")));
        }
        let mut assumptions = g.assumptions.clone();
        assumptions.sort_by(|a, b| (assumption_strength(a), a).cmp(&(assumption_strength(b), b)));
        assumptions.dedup();
        if assumptions.len() != g.assumptions.len() {
            return Err(invalid("`assumptions` lists an assumption twice".into()));
        }
        // The trigger dimensions: explicit for the module that has a trigger, absent for
        // the one that has none (a filter on them would silently judge nothing).
        let has_trigger = g.module == "xss";
        let (setups, interactions) = match (has_trigger, &g.setups, &g.interactions) {
            (true, Some(s), Some(i)) => (
                Some(ordered("setups", s, SETUPS).map_err(invalid)?),
                Some(ordered("interactions", i, INTERACTIONS).map_err(invalid)?),
            ),
            (true, _, _) => {
                return Err(invalid(format!(
                    "module {:?} needs `setups` and `interactions` (the trigger dimensions the gate judges, \
                     explicit: {SETUPS:?}, {INTERACTIONS:?})",
                    g.module
                )))
            }
            (false, None, None) => (None, None),
            (false, _, _) => {
                return Err(invalid(format!(
                    "`setups` / `interactions` do not apply to module {:?} (its findings have no trigger)",
                    g.module
                )))
            }
        };
        if g.seeds.is_empty() {
            return Err(invalid("`seeds` is empty".into()));
        }
        let mut seen = BTreeSet::new();
        if let Some(dup) = g.seeds.iter().find(|s| !seen.insert(s.as_str())) {
            return Err(invalid(format!("seed {dup:?} listed twice in `seeds`")));
        }
        let baseline_master_seeds = g.baseline_master_seeds.unwrap_or_else(|| vec![g.master_seed]);
        let mut seen = BTreeSet::new();
        if let Some(dup) = baseline_master_seeds.iter().find(|m| !seen.insert(**m)) {
            return Err(invalid(format!("master seed {dup} listed twice in `baseline_master_seeds`")));
        }
        if !baseline_master_seeds.contains(&g.master_seed) {
            return Err(invalid(format!(
                "`baseline_master_seeds` {baseline_master_seeds:?} must contain the gate's `master_seed` {} (the \
                 baseline must hold every fingerprint the gate's own run finds)",
                g.master_seed
            )));
        }
        Ok(GateConfig {
            module: g.module,
            master_seed: g.master_seed,
            baseline_master_seeds,
            budget: g.budget,
            mode,
            pls: g.pls,
            assumptions,
            setups,
            interactions,
            seeds: g.seeds,
        })
    }

    /// The finding is one the gate judges: in scope, its assumption in the gate set and
    /// (XSS) its trigger setup and interaction in the configured sets. The rest stays in
    /// the report, out of the gate and of the baseline.
    pub fn judges(&self, f: &Finding) -> bool {
        let within = |set: &Option<Vec<String>>, value: &Option<String>| match set {
            None => true,
            Some(set) => value.as_ref().is_some_and(|v| set.contains(v)),
        };
        !f.out_of_scope
            && self.assumptions.contains(&f.assumption)
            && within(&self.setups, &f.trigger_setup)
            && within(&self.interactions, &f.interaction)
    }

    pub fn load(path: &Path) -> Result<Self, GateError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| GateError::Io { file: path.to_path_buf(), message: e.to_string() })?;
        Self::parse(&text, path)
    }

    /// The search configuration of every gate seed × PL (patience, depth and shrinking
    /// are the crate defaults, recorded in [`GateParams`]).
    pub fn search_config(&self) -> SearchConfig {
        SearchConfig::new(&self.module, self.budget).with_mode(self.mode)
    }

    /// Keep only the gate's seeds of `set`, in `gate.toml` order. `file` names
    /// `gate.toml` in the error for an id the loader did not produce.
    pub fn select(&self, set: &SeedSet, file: &Path) -> Result<SeedSet, GateError> {
        let mut seeds = Vec::with_capacity(self.seeds.len());
        for id in &self.seeds {
            match set.seeds.iter().find(|s| &s.id == id && s.module == self.module) {
                Some(s) => seeds.push(s.clone()),
                None => {
                    return Err(GateError::UnknownSeed {
                        file: file.to_path_buf(),
                        id: id.clone(),
                        module: self.module.clone(),
                    })
                }
            }
        }
        let contexts = set.contexts.iter().filter(|(id, _)| self.seeds.contains(id)).map(|(k, v)| (k.clone(), v.clone())).collect();
        Ok(SeedSet { seeds, skipped: Vec::new(), contexts })
    }
}

// ── parameters recorded in the baseline ──────────────────────────────────────────────

/// Everything that decides what the gate's search finds, as recorded in the baseline.
/// A baseline generated with other parameters is not compared ([`preflight`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateParams {
    pub module: String,
    pub master_seed: u64,
    /// The master seeds whose union the baseline is.
    pub baseline_master_seeds: Vec<u64>,
    pub budget: u64,
    pub mode: String,
    pub pls: Vec<u8>,
    pub assumptions: Vec<String>,
    /// XSS only ([`GateConfig::setups`]); absent — not serialized — for SQLi, so its
    /// recorded parameters and their fingerprint are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setups: Option<Vec<String>>,
    /// XSS only ([`GateConfig::interactions`]); absent for SQLi.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactions: Option<Vec<String>>,
    /// Crate defaults of the search and of the shrinking ([`SearchConfig::new`]).
    pub patience: u64,
    pub max_depth: usize,
    pub shrink_budget: u64,
    pub anti_degeneration: bool,
    /// The gate seed ids, in order.
    pub seeds: Vec<String>,
    /// FNV-1a over every gate seed's definition (channel, payload, context, reviewed
    /// context override, dialects, min PL, source): editing a gate seed — in
    /// `seeds/*.toml` or in the corpus — changes it.
    pub seed_definitions: String,
    /// The module's mutator registry ([`registry_fingerprint`]: every mutator's id and
    /// declared forms, in order): a mutator added, removed, reordered or given another form
    /// changes the gate's trajectories, so it asks to regenerate the baseline even when no
    /// lexer changed (FUZZ-SHRINK-S11 D-4). A baseline written before this field has none
    /// (empty, not serialized): it still loads, and the gate asks to regenerate it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mutator_registry: String,
}

impl GateParams {
    /// The parameters of `cfg` over its selected seed set `gate_set` ([`GateConfig::select`]),
    /// searched with `mutators` (the module's registry).
    pub fn of<L: Target>(cfg: &GateConfig, gate_set: &SeedSet, mutators: &[Box<dyn Mutator<L>>]) -> Self {
        let sc = cfg.search_config();
        let mut bytes = Vec::new();
        let mut field = |b: &[u8]| {
            bytes.extend_from_slice(&(b.len() as u64).to_le_bytes());
            bytes.extend_from_slice(b);
        };
        field(b"waf-adversarial/gate-seeds");
        for s in &gate_set.seeds {
            field(s.id.as_bytes());
            field(s.module.as_bytes());
            field(format!("{:?}", s.probe.channel).as_bytes());
            field(s.probe.payload.as_bytes());
            field(s.context.as_bytes());
            field(gate_set.contexts.get(&s.id).map_or("", |c| c.context.as_str()).as_bytes());
            field(s.dialects.join(",").as_bytes());
            field(&[s.min_pl]);
            field(s.source.as_bytes());
        }
        GateParams {
            module: cfg.module.clone(),
            master_seed: cfg.master_seed,
            baseline_master_seeds: cfg.baseline_master_seeds.clone(),
            budget: cfg.budget,
            mode: cfg.mode.label(),
            pls: cfg.pls.clone(),
            assumptions: cfg.assumptions.clone(),
            setups: cfg.setups.clone(),
            interactions: cfg.interactions.clone(),
            patience: sc.patience,
            max_depth: sc.max_depth,
            shrink_budget: sc.shrink.budget,
            anti_degeneration: sc.shrink.anti_degeneration,
            seeds: cfg.seeds.clone(),
            seed_definitions: format!("{:016x}", fnv1a64(&bytes)),
            mutator_registry: registry_fingerprint(mutators),
        }
    }

    /// FNV-1a over the canonical JSON of the parameters.
    pub fn fingerprint(&self) -> String {
        let json = serde_json::to_string(self).expect("parameters always serialize");
        format!("{:016x}", fnv1a64(json.as_bytes()))
    }

    /// `field: old → new` for every field that differs from `other` (`self` = old).
    pub fn differences(&self, current: &GateParams) -> Vec<String> {
        let a = serde_json::to_value(self).expect("parameters always serialize");
        let b = serde_json::to_value(current).expect("parameters always serialize");
        let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else { return Vec::new() };
        // A field only one side has (an older baseline) differs too: it reads `-`.
        let absent = serde_json::Value::String("-".to_string());
        let keys: Vec<&String> = a.keys().chain(b.keys().filter(|k| !a.contains_key(*k))).collect();
        keys.into_iter()
            .map(|k| (k, a.get(k).unwrap_or(&absent)))
            .filter(|(k, v)| b.get(*k) != Some(*v))
            .map(|(k, v)| match k.as_str() {
                "seeds" => {
                    let old: BTreeSet<&str> = self.seeds.iter().map(String::as_str).collect();
                    let new: BTreeSet<&str> = current.seeds.iter().map(String::as_str).collect();
                    let removed: Vec<&&str> = old.difference(&new).collect();
                    let added: Vec<&&str> = new.difference(&old).collect();
                    format!("seeds: removed {removed:?}, added {added:?} (or reordered)")
                }
                _ => format!("{k}: {v} → {}", b.get(k).map_or("-".to_string(), |v| v.to_string())),
            })
            .collect()
    }
}

// ── the baseline file ────────────────────────────────────────────────────────────────

/// Human triage of a baseline fingerprint (kept by [`update`] while it survives).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Triage {
    pub status: TriageStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TriageStatus {
    /// Known, not triaged yet / being fixed.
    Open,
    /// An accepted limit (plan §2.7: with a reason).
    Accepted,
}

/// One known fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub fingerprint: String,
    pub module: String,
    pub pl: u8,
    pub class: String,
    pub channel_type: String,
    pub assumption: String,
    pub assumptions_seen: Vec<String>,
    /// XSS only (absent — not serialized — for SQLi, so its entries are unchanged): the
    /// finding's interaction and trigger setup ([`Finding::interaction`],
    /// [`Finding::trigger_setup`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_setup: Option<String>,
    /// The master seeds (of `baseline_master_seeds`) whose run found this fingerprint,
    /// ascending. Generated, like every field but `triage`.
    pub found_by: Vec<u64>,
    pub skeleton: String,
    /// A minimized example payload (the one the generating run kept).
    pub payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
}

impl Entry {
    pub fn of(f: &Finding) -> Self {
        Entry {
            fingerprint: f.fingerprint.clone(),
            module: f.module.clone(),
            pl: f.pl,
            class: f.class.clone(),
            channel_type: f.channel_type.clone(),
            assumption: f.assumption.clone(),
            assumptions_seen: f.assumptions_seen.clone(),
            interaction: f.interaction.clone(),
            trigger_setup: f.trigger_setup.clone(),
            found_by: vec![f.master_seed],
            skeleton: f.skeleton.clone(),
            payload: f.payload.clone(),
            triage: None,
        }
    }
}

/// `baseline/<module>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    /// The [`FORMAT_VERSION`] of the file.
    pub format_version: u32,
    /// The skeleton version of the module's grammar the fingerprints were computed with
    /// ([`skeleton_version_of`]).
    pub skeleton_version: u32,
    /// [`GateParams::fingerprint`] of `params`.
    pub params_fingerprint: String,
    pub params: GateParams,
    /// [`entries_fingerprint`] of `entries`: every field but `triage`.
    pub entries_fingerprint: String,
    /// Sorted by (PL, fingerprint), one per fingerprint.
    pub entries: Vec<Entry>,
    /// Only for a file of another [`FORMAT_VERSION`] (then `entries` is empty): the
    /// triages read tolerantly from it, by fingerprint, or why they could not be.
    #[serde(skip)]
    pub carried_triage: Option<Result<Vec<CarriedTriage>, String>>,
}

/// A triage read from a baseline of another [`FORMAT_VERSION`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedTriage {
    pub pl: u8,
    pub fingerprint: String,
    pub triage: Triage,
}

/// The triages of a baseline of any format, by (PL, fingerprint) only: every entry
/// that has a `triage` must have a `pl` and a `fingerprint`, and the triage must parse.
fn read_triage_tolerantly(text: &str) -> Result<Vec<CarriedTriage>, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let entries = v.get("entries").and_then(|e| e.as_array()).ok_or("no `entries` array")?;
    let mut out = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let Some(t) = e.get("triage").filter(|t| !t.is_null()) else { continue };
        let fingerprint = e
            .get("fingerprint")
            .and_then(|f| f.as_str())
            .ok_or(format!("entry #{i} has a triage but no `fingerprint`"))?
            .to_string();
        let pl = e
            .get("pl")
            .and_then(|p| p.as_u64())
            .filter(|p| (1..=3).contains(p))
            .ok_or(format!("entry {fingerprint} has a triage but no valid `pl`"))? as u8;
        let triage: Triage =
            serde_json::from_value(t.clone()).map_err(|err| format!("entry {fingerprint}: `triage`: {err}"))?;
        out.push(CarriedTriage { pl, fingerprint, triage });
    }
    Ok(out)
}

/// FNV-1a over the canonical JSON of `entries` with their `triage` left out: the
/// triage is the only part of the baseline a human edits by hand.
pub fn entries_fingerprint(entries: &[Entry]) -> String {
    let mut bytes = Vec::new();
    for e in entries {
        let e = Entry { triage: None, ..e.clone() };
        bytes.extend_from_slice(serde_json::to_string(&e).expect("entries always serialize").as_bytes());
        bytes.push(b'\n');
    }
    format!("{:016x}", fnv1a64(&bytes))
}

/// Only the version: read first, so a baseline from another skeleton version is
/// reported as such even when the rest of its format changed too.
#[derive(Deserialize)]
struct VersionOnly {
    /// Absent: format 1.
    #[serde(default = "format_one")]
    format_version: u32,
    skeleton_version: u32,
    /// The module, when it can be read: it picks the CURRENT skeleton version the file is
    /// checked against.
    #[serde(default)]
    params: Option<ModuleOnly>,
}

#[derive(Deserialize)]
struct ModuleOnly {
    #[serde(default)]
    module: String,
}

fn format_one() -> u32 {
    1
}

impl Baseline {
    /// The path of `module`'s baseline in `dir`.
    pub fn path(dir: &Path, module: &str) -> PathBuf {
        dir.join(format!("{module}.json"))
    }

    /// Parse a baseline. A different `skeleton_version` is NOT an error here (see
    /// [`preflight`]); everything else is checked: the parameter fingerprint, the order,
    /// the uniqueness, each entry's fingerprint against its own fields and the entries'
    /// fingerprint ([`entries_fingerprint`]). So the ONLY accepted hand edit is an
    /// entry's `triage` (added, changed or removed; an `accepted` triage needs a
    /// reason, plan §2.7), with any key order and spacing.
    pub fn parse(text: &str, file: &Path) -> Result<Self, GateError> {
        let parse_err = |e: serde_json::Error| GateError::Parse { file: file.to_path_buf(), message: e.to_string() };
        let version: VersionOnly = serde_json::from_str(text).map_err(parse_err)?;
        let current_skeleton = version.params.as_ref().and_then(|p| skeleton_version_of(&p.module)).unwrap_or(SKELETON_VERSION);
        // What preflight needs to say "regenerate", nothing else.
        let stub = |carried_triage| Baseline {
            format_version: version.format_version,
            skeleton_version: version.skeleton_version,
            params_fingerprint: String::new(),
            params: GateParams::empty(),
            entries_fingerprint: String::new(),
            entries: Vec::new(),
            carried_triage,
        };
        // Another file format: not read as one, only its triages (for the update).
        if version.format_version != FORMAT_VERSION {
            return Ok(stub(Some(read_triage_tolerantly(text))));
        }
        let b: Baseline = match serde_json::from_str(text) {
            Ok(b) => b,
            // Another skeleton version may also mean another entry format.
            Err(_) if version.skeleton_version != current_skeleton => return Ok(stub(None)),
            Err(e) => return Err(parse_err(e)),
        };
        let invalid = |message: String| GateError::Invalid { file: file.to_path_buf(), message };
        let update = update_command(&b.params.module);
        if b.params.fingerprint() != b.params_fingerprint {
            return Err(invalid(format!(
                "`params_fingerprint` {} does not match the recorded `params` ({}): the file was edited by hand; \
                 regenerate it with `{update}`",
                b.params_fingerprint,
                b.params.fingerprint()
            )));
        }
        for w in b.entries.windows(2) {
            if (w[0].pl, &w[0].fingerprint) >= (w[1].pl, &w[1].fingerprint) {
                return Err(invalid(format!(
                    "entries not sorted by (pl, fingerprint) or duplicated at {} / {}",
                    w[0].fingerprint, w[1].fingerprint
                )));
            }
        }
        let expected = entries_fingerprint(&b.entries);
        if b.entries_fingerprint != expected {
            return Err(invalid(format!(
                "`entries_fingerprint` {} does not match the entries ({expected}): an entry was added, removed or \
                 edited by hand (only `triage` may be edited by hand); regenerate the file with `{update}`",
                b.entries_fingerprint
            )));
        }
        for e in &b.entries {
            if let Some(Triage { status: TriageStatus::Accepted, reason }) = &e.triage {
                if reason.trim().is_empty() {
                    return Err(invalid(format!("entry {}: an `accepted` triage needs a `reason` (plan §2.7)", e.fingerprint)));
                }
            }
        }
        for e in &b.entries {
            let expected = fingerprint_at(b.skeleton_version, &e.class, &e.module, &e.channel_type, e.pl, &e.skeleton);
            if e.fingerprint != expected || e.module != b.params.module {
                return Err(invalid(format!(
                    "entry {} does not match its own fields (fingerprint of them: {expected}, module {}): edited by hand?",
                    e.fingerprint, e.module
                )));
            }
        }
        Ok(b)
    }

    /// Read `path`; `Ok(None)` when the file does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>, GateError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text, path).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(GateError::Io { file: path.to_path_buf(), message: e.to_string() }),
        }
    }

    /// The file's text: indented JSON with ONE entry per line (diff-friendly), `\n`
    /// line ends, a final newline.
    pub fn render(&self) -> String {
        let params = serde_json::to_string_pretty(&self.params).expect("parameters always serialize");
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"format_version\": {},\n", self.format_version));
        out.push_str(&format!("  \"skeleton_version\": {},\n", self.skeleton_version));
        out.push_str(&format!("  \"params_fingerprint\": {},\n", serde_json::Value::from(self.params_fingerprint.as_str())));
        out.push_str("  \"params\": ");
        out.push_str(&params.replace('\n', "\n  "));
        out.push_str(&format!(
            ",\n  \"entries_fingerprint\": {},\n  \"entries\": [",
            serde_json::Value::from(self.entries_fingerprint.as_str())
        ));
        for (i, e) in self.entries.iter().enumerate() {
            out.push_str(if i == 0 { "\n    " } else { ",\n    " });
            out.push_str(&serde_json::to_string(e).expect("entries always serialize"));
        }
        out.push_str(if self.entries.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" });
        out
    }
}

impl GateParams {
    fn empty() -> Self {
        GateParams {
            module: String::new(),
            master_seed: 0,
            baseline_master_seeds: Vec::new(),
            budget: 0,
            mode: String::new(),
            pls: Vec::new(),
            assumptions: Vec::new(),
            setups: None,
            interactions: None,
            patience: 0,
            max_depth: 0,
            shrink_budget: 0,
            anti_degeneration: false,
            seeds: Vec::new(),
            seed_definitions: String::new(),
            mutator_registry: String::new(),
        }
    }
}

// ── running the gate ─────────────────────────────────────────────────────────────────

/// One `PREFILTER_UNSOUND` evaluation (the fast path disagreed with the full path).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnsoundEval {
    pub pl: u8,
    pub channel: String,
    pub payload: String,
    pub violations: Vec<String>,
}

/// Records every `PREFILTER_UNSOUND` evaluation of the wrapped oracle — the search's
/// AND the shrinking's (the search itself records only its own).
struct Watch<'a> {
    pl: u8,
    inner: &'a dyn Oracle,
    unsound: Mutex<Vec<UnsoundEval>>,
}

impl Oracle for Watch<'_> {
    fn eval(&self, p: &Probe) -> Eval {
        let e = self.inner.eval(p);
        if e.prefilter_unsound() {
            let u = UnsoundEval {
                pl: self.pl,
                channel: p.channel.to_string(),
                payload: p.payload.clone(),
                violations: e.prefilter.iter().map(|v| format!("{v:?}")).collect(),
            };
            self.unsound.lock().unwrap_or_else(|e| e.into_inner()).push(u);
        }
        e
    }

    fn match_multiplicity(&self, p: &Probe, eval: &Eval) -> u32 {
        self.inner.match_multiplicity(p, eval)
    }
}

/// A gate seed × PL the gate did not search ([`Failure::SeedNotSearched`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NotSearched {
    pub seed_id: String,
    pub pl: u8,
    pub reason: String,
}

/// What one gate run produced.
#[derive(Debug, Clone)]
pub struct GateRun<L: Target = crate::mutator::Sql> {
    /// One search per master seed (the gate's own: one; [`execute_baseline`]: every
    /// `baseline_master_seeds` entry, in order).
    pub runs: Vec<Run<L>>,
    /// Seed × PL units that panicked (left out of `run`).
    pub panics: Vec<UnitPanic>,
    /// Every `PREFILTER_UNSOUND` evaluation, sorted and deduplicated.
    pub unsound: Vec<UnsoundEval>,
    /// Every finding of every run, deduplicated by fingerprint (the report's view).
    pub findings: Vec<Finding>,
    /// The findings the gate judges: in scope, assumption in the gate set; one per
    /// fingerprint over every run, `assumptions_seen` over every finding of the
    /// fingerprint.
    pub gated: Vec<Finding>,
    /// For each gated (PL, fingerprint): the master seeds whose run found it (as a
    /// gated finding), ascending.
    pub found_by: FoundBy,
    /// Gate seed × PL units (from the seed's `min_pl`) that were not searched: not
    /// blocked at origin, or excluded by the transport guard. Sorted, deduplicated over
    /// the master seeds (the origin does not depend on them).
    pub not_searched: Vec<NotSearched>,
}

/// (PL, fingerprint) → the master seeds that found it, ascending.
pub type FoundBy = BTreeMap<(u8, String), Vec<u64>>;

/// Run the gate's search: `gate_set` (from [`GateConfig::select`]) at each of `oracles`
/// (one per PL of `cfg`), with the gate's master seed, on `threads` workers.
pub fn execute<L: Target>(
    cfg: &GateConfig,
    gate_set: &SeedSet,
    oracles: &[(u8, &dyn Oracle)],
    mutators: &[Box<dyn Mutator<L>>],
    threads: usize,
) -> GateRun<L> {
    execute_masters(cfg, gate_set, oracles, mutators, threads, &[cfg.master_seed])
}

/// The search `--update-baseline` records: [`execute`] with every master seed of
/// `cfg.baseline_master_seeds` (one after the other, each on `threads` workers), the
/// findings deduplicated over the union of the runs.
pub fn execute_baseline<L: Target>(
    cfg: &GateConfig,
    gate_set: &SeedSet,
    oracles: &[(u8, &dyn Oracle)],
    mutators: &[Box<dyn Mutator<L>>],
    threads: usize,
) -> GateRun<L> {
    execute_masters(cfg, gate_set, oracles, mutators, threads, &cfg.baseline_master_seeds)
}

fn execute_masters<L: Target>(
    cfg: &GateConfig,
    gate_set: &SeedSet,
    oracles: &[(u8, &dyn Oracle)],
    mutators: &[Box<dyn Mutator<L>>],
    threads: usize,
    masters: &[u64],
) -> GateRun<L> {
    assert_eq!(cfg.module, L::MODULE, "the gate of module {:?} run with the {} grammar", cfg.module, L::MODULE);
    let watches: Vec<Watch<'_>> =
        oracles.iter().map(|&(pl, inner)| Watch { pl, inner, unsound: Mutex::new(Vec::new()) }).collect();
    let watched: Vec<(u8, &dyn Oracle)> = watches.iter().map(|w| (w.pl, w as &dyn Oracle)).collect();
    let mut runs = Vec::with_capacity(masters.len());
    let mut panics = Vec::new();
    for &master in masters {
        let (run, p) = run_parallel(gate_set, &watched, mutators, &cfg.search_config(), master, threads);
        runs.push(run);
        panics.extend(p);
    }
    let mut unsound: Vec<UnsoundEval> =
        watches.into_iter().flat_map(|w| w.unsound.into_inner().unwrap_or_else(|e| e.into_inner())).collect();
    unsound.sort();
    unsound.dedup();

    // Master seed order, then each run's own order: dedup's last tie-break.
    let all: Vec<Finding> = runs.iter().flat_map(|run| finding::collect(run, PIPELINE_ORACLE)).collect();
    let gated_raw: Vec<Finding> = all.iter().filter(|f| cfg.judges(f)).cloned().collect();
    let mut found_by = FoundBy::new();
    for f in &gated_raw {
        let masters = found_by.entry((f.pl, f.fingerprint.clone())).or_default();
        if !masters.contains(&f.master_seed) {
            masters.push(f.master_seed);
            masters.sort_unstable();
        }
    }
    let findings = finding::dedup(all);
    let seen: BTreeMap<(u8, String), Vec<String>> =
        findings.iter().map(|f| ((f.pl, f.fingerprint.clone()), f.assumptions_seen.clone())).collect();
    let mut gated = finding::dedup(gated_raw);
    for f in &mut gated {
        if let Some(s) = seen.get(&(f.pl, f.fingerprint.clone())) {
            f.assumptions_seen = s.clone();
        }
    }
    let mut not_searched: Vec<NotSearched> = runs
        .iter()
        .flat_map(|run| &run.runs)
        .filter_map(|r| {
            let reason = if r.prepared.excluded() {
                r.prepared.zero.as_ref().map(|z| z.describe(L::VALUE_NOUN)).unwrap_or_default()
            } else if !r.blocked_at_origin() {
                format!("not blocked at origin (score {}): the unmutated seed already passes", r.origin.score)
            } else {
                return None;
            };
            Some(NotSearched { seed_id: r.seed_id.clone(), pl: r.pl, reason })
        })
        .collect();
    not_searched.sort();
    not_searched.dedup();
    GateRun { runs, panics, unsound, findings, gated, found_by, not_searched }
}

// ── judging ──────────────────────────────────────────────────────────────────────────

/// Why the gate fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `module`'s baseline file has another [`FORMAT_VERSION`]: fingerprints not compared.
    FormatVersion { module: String, baseline: u32, current: u32 },
    /// `module`'s baseline was generated with another skeleton version of its grammar
    /// ([`skeleton_version_of`]): fingerprints not compared.
    SkeletonVersion { module: String, baseline: u32, current: u32 },
    /// `module`'s baseline was generated with other gate parameters: fingerprints not
    /// compared.
    ParamsChanged { module: String, differences: Vec<String> },
    /// A gated finding whose fingerprint the baseline does not have.
    NewFingerprint(Box<Finding>),
    PrefilterUnsound(UnsoundEval),
    Panic(UnitPanic),
    /// A gate seed × PL that was not searched ([`GateRun::not_searched`]).
    SeedNotSearched(NotSearched),
}

/// What [`compare`] concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub failures: Vec<Failure>,
    /// Baseline entries no gated finding has any more although one of this run's
    /// master seeds found them (a fix or a change of trajectory: listed, never a
    /// failure).
    pub no_longer_observed: Vec<Entry>,
    /// Baseline entries not found by this run that only OTHER master seeds found:
    /// this run cannot tell whether they still exist (counted, not listed).
    pub not_checkable: usize,
}

impl Verdict {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// The checks that make a fingerprint comparison meaningless, in order: a different
/// file format ([`FORMAT_VERSION`]), skeleton version, gate parameters.
pub fn preflight(baseline: &Baseline, params: &GateParams, skeleton_version: u32) -> Option<Failure> {
    let module = params.module.clone();
    if baseline.format_version != FORMAT_VERSION {
        return Some(Failure::FormatVersion { module, baseline: baseline.format_version, current: FORMAT_VERSION });
    }
    if baseline.skeleton_version != skeleton_version {
        return Some(Failure::SkeletonVersion { module, baseline: baseline.skeleton_version, current: skeleton_version });
    }
    if baseline.params_fingerprint != params.fingerprint() {
        return Some(Failure::ParamsChanged { module, differences: baseline.params.differences(params) });
    }
    None
}

/// Judge a gate run against the baseline (after [`preflight`] passed).
pub fn compare<L: Target>(baseline: &Baseline, gate: &GateRun<L>) -> Verdict {
    let known: BTreeSet<(u8, &str)> = baseline.entries.iter().map(|e| (e.pl, e.fingerprint.as_str())).collect();
    let found: BTreeSet<(u8, &str)> = gate.gated.iter().map(|f| (f.pl, f.fingerprint.as_str())).collect();
    let mut failures: Vec<Failure> = gate.panics.iter().cloned().map(Failure::Panic).collect();
    failures.extend(gate.unsound.iter().cloned().map(Failure::PrefilterUnsound));
    failures.extend(gate.not_searched.iter().cloned().map(Failure::SeedNotSearched));
    failures.extend(
        gate.gated
            .iter()
            .filter(|f| !known.contains(&(f.pl, f.fingerprint.as_str())))
            .map(|f| Failure::NewFingerprint(Box::new(f.clone()))),
    );
    // An entry is checkable by this run when one of its master seeds found it.
    let masters: BTreeSet<u64> = gate.runs.iter().map(|r| r.master_seed).collect();
    let (no_longer_observed, unchecked): (Vec<Entry>, Vec<Entry>) = baseline
        .entries
        .iter()
        .filter(|e| !found.contains(&(e.pl, e.fingerprint.as_str())))
        .cloned()
        .partition(|e| e.found_by.iter().any(|m| masters.contains(m)));
    Verdict { failures, no_longer_observed, not_checkable: unchecked.len() }
}

/// The whole gate: [`preflight`] first — on a skeleton-version or parameter mismatch the
/// search is NOT run and the verdict holds only that failure (never N false new
/// fingerprints) — then the search (`run`) and [`compare`]. The run is returned when it
/// happened.
pub fn check<L: Target>(
    baseline: &Baseline,
    params: &GateParams,
    skeleton_version: u32,
    run: impl FnOnce() -> GateRun<L>,
) -> (Verdict, Option<GateRun<L>>) {
    if let Some(f) = preflight(baseline, params, skeleton_version) {
        return (Verdict { failures: vec![f], no_longer_observed: Vec::new(), not_checkable: 0 }, None);
    }
    let g = run();
    (compare(baseline, &g), Some(g))
}

/// The file a new finding is written to for `--replay`.
pub fn replay_file(dir: &Path, f: &Finding) -> PathBuf {
    dir.join(format!("{}-pl{}.json", f.fingerprint, f.pl))
}

/// Write every new finding of `verdict` to [`replay_file`] in `dir` (created).
pub fn write_replay_files(dir: &Path, verdict: &Verdict) -> std::io::Result<()> {
    let new: Vec<&Finding> = verdict
        .failures
        .iter()
        .filter_map(|f| match f {
            Failure::NewFingerprint(f) => Some(f.as_ref()),
            _ => None,
        })
        .collect();
    if new.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    for f in new {
        std::fs::write(replay_file(dir, f), f.to_json() + "\n")?;
    }
    Ok(())
}

impl Failure {
    /// The human message. `baseline_file` names the baseline; `replay_dir` is where
    /// [`write_replay_files`] put the new findings.
    pub fn message(&self, baseline_file: &Path, replay_dir: &Path) -> String {
        match self {
            Failure::FormatVersion { module, baseline, current } => format!(
                "baseline must be regenerated (format_version {baseline} → {current}): {} is in baseline file \
                 format {baseline} and the crate writes format {current}; fingerprints were NOT compared. \
                 Regenerate it with `{}`: it carries each entry's triage over by fingerprint when \
                 the old file can still be read, and refuses (saying why) when it cannot.",
                baseline_file.display(),
                update_command(module)
            ),
            Failure::SkeletonVersion { module, baseline, current } => format!(
                "baseline must be regenerated ({} {baseline} → {current}): {} was generated with \
                 skeleton version {baseline} and the crate is at {current}, so its fingerprints cannot match; they \
                 were NOT compared. Regenerate it with `{}` and review the diff (the triage of an \
                 entry whose fingerprint changed must be carried over by hand: the update lists those entries).",
                skeleton_constant(module),
                baseline_file.display(),
                update_command(module)
            ),
            Failure::ParamsChanged { module, differences } => format!(
                "baseline must be regenerated (gate parameters changed: {}): {} was generated with other gate \
                 parameters ({}, the gate seeds' definitions, the mutator registry or the search \
                 defaults), so the search follows other trajectories; fingerprints were NOT compared. Regenerate it with `{}` \
                 and review the diff.",
                if differences.is_empty() { "-".to_string() } else { differences.join("; ") },
                baseline_file.display(),
                GATE_MODULES.iter().find(|(m, _)| m == module).map_or("its gate file", |(_, f)| f),
                update_command(module)
            ),
            Failure::NewFingerprint(f) => format!(
                "NEW bypass fingerprint {fp} ({module} PL{pl}, {class}{inc}), not in {file}\n\
                 \x20   channel:    {ctype} ({cname})\n\
                 \x20   skeleton:   {skel}\n\
                 \x20   payload:    {payload:?} (minimized; seed {seed}, assumption {assumption})\n\
                 \x20   replay:     {REPLAY_COMMAND} {replay}\n\
                 \x20   This may be a PRE-EXISTING bypass that a change of trajectory (rules, weights, mutators, \
                 seeds) let the fixed search reach now, not one your change introduced: replay it on the base \
                 branch before concluding. Triage it (plan §2.7: fix the rule with a corpus case, or accept the \
                 limit); to record it in the baseline: {update}",
                fp = f.fingerprint,
                module = f.module,
                pl = f.pl,
                class = f.class,
                inc = if f.b1_incidental { ", incidental" } else { "" },
                file = baseline_file.display(),
                ctype = f.channel_type,
                cname = f.channel_name,
                skel = f.skeleton,
                payload = f.payload,
                seed = f.seed_id,
                assumption = f.assumption,
                replay = replay_file(replay_dir, f).display(),
                update = update_command(&f.module),
            ),
            Failure::PrefilterUnsound(u) => format!(
                "PREFILTER_UNSOUND at PL{} on {}: {:?} — the fast path disagrees with the full path ({}); the \
                 prefilter must stay sound (ARCHITECTURE.md §7)",
                u.pl,
                u.channel,
                u.payload,
                u.violations.join(", ")
            ),
            Failure::Panic(p) => format!("PANIC in seed {} at PL{}: {}", p.seed_id, p.pl, p.message),
            Failure::SeedNotSearched(n) => format!(
                "gate seed {} NOT SEARCHED at PL{}: {} — a gate seed guards its family only while the search runs \
                 on it; if a detection change lets the seed itself through, that is a regression to fix, otherwise \
                 replace the seed in the gate file (and regenerate the baseline)",
                n.seed_id, n.pl, n.reason
            ),
        }
    }
}

/// The whole verdict as text: failures first, then the fingerprints no longer observed.
pub fn render(verdict: &Verdict, baseline_file: &Path, replay_dir: &Path) -> String {
    let mut out = String::new();
    if verdict.failures.is_empty() {
        out.push_str("gate PASSED: every gated finding is in the baseline\n");
    } else {
        out.push_str(&format!("gate FAILED ({} failure(s)):\n", verdict.failures.len()));
        for f in &verdict.failures {
            out.push_str("- ");
            out.push_str(&f.message(baseline_file, replay_dir));
            out.push('\n');
        }
    }
    if !verdict.no_longer_observed.is_empty() {
        out.push_str(&format!(
            "{} baseline fingerprint(s) no longer observed (a fix or a change of trajectory; not a failure — \
             `{UPDATE_COMMAND}` drops them):\n",
            verdict.no_longer_observed.len()
        ));
        for e in &verdict.no_longer_observed {
            out.push_str(&format!("  - {} PL{} {} {} {:?}\n", e.fingerprint, e.pl, e.channel_type, e.skeleton, e.payload));
        }
    }
    if verdict.not_checkable > 0 {
        out.push_str(&format!(
            "{} baseline fingerprint(s) not observed were found only by other master seeds of \
             `baseline_master_seeds`: not checkable by this gate (not listed)\n",
            verdict.not_checkable
        ));
    }
    out
}

// ── updating ─────────────────────────────────────────────────────────────────────────

/// What [`update`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSummary {
    /// New fingerprints (PL, fingerprint).
    pub added: Vec<(u8, String)>,
    /// Entries of the old baseline that are gone (with their triage, if any).
    pub removed: Vec<Entry>,
    /// Entries that survived (their triage kept); from an old-format baseline, the
    /// triages carried over.
    pub kept: usize,
    /// From an old-format baseline: the triages whose fingerprint is gone.
    pub lost_triage: Vec<CarriedTriage>,
}

/// A new baseline for `params` from the gated findings (`found_by` from the same run,
/// [`GateRun::found_by`]), keeping the triage of every surviving fingerprint of `old`.
/// An `old` of another [`FORMAT_VERSION`] gives its triages by fingerprint; when they
/// could not be read, the update is refused (the message says why), since writing
/// would drop them.
pub fn update(
    old: Option<&Baseline>,
    params: GateParams,
    gated: &[Finding],
    found_by: &FoundBy,
) -> Result<(Baseline, UpdateSummary), String> {
    let carried: Option<&Vec<CarriedTriage>> = match old.and_then(|b| b.carried_triage.as_ref().map(|c| (b, c))) {
        None => None,
        Some((_, Ok(list))) => Some(list),
        Some((b, Err(why))) => {
            return Err(format!(
                "the existing baseline is in file format {} (the crate writes {FORMAT_VERSION}) and its triage \
                 cannot be read ({why}), so it cannot be carried over: NOT updated. Fix the file, or move it away \
                 to regenerate without its triage",
                b.format_version
            ))
        }
    };
    let old_entries: BTreeMap<(u8, &str), &Entry> = match (old, carried) {
        (Some(b), None) => b.entries.iter().map(|e| ((e.pl, e.fingerprint.as_str()), e)).collect(),
        _ => BTreeMap::new(),
    };
    let carried_by_fp: BTreeMap<(u8, &str), &Triage> =
        carried.map(|c| c.iter().map(|t| ((t.pl, t.fingerprint.as_str()), &t.triage)).collect()).unwrap_or_default();
    let mut entries: Vec<Entry> = gated.iter().map(Entry::of).collect();
    entries.sort_by(|a, b| (a.pl, &a.fingerprint).cmp(&(b.pl, &b.fingerprint)));
    entries.dedup_by(|a, b| (a.pl, &a.fingerprint) == (b.pl, &b.fingerprint));
    let mut added = Vec::new();
    let mut kept = 0;
    for e in &mut entries {
        if let Some(masters) = found_by.get(&(e.pl, e.fingerprint.clone())) {
            e.found_by = masters.clone();
        }
        let key = (e.pl, e.fingerprint.as_str());
        match (old_entries.get(&key), carried_by_fp.get(&key)) {
            (Some(prev), _) => {
                e.triage = prev.triage.clone();
                kept += 1;
            }
            (None, Some(t)) => {
                e.triage = Some((*t).clone());
                kept += 1;
            }
            (None, None) => added.push((e.pl, e.fingerprint.clone())),
        }
    }
    let now: BTreeSet<(u8, &str)> = entries.iter().map(|e| (e.pl, e.fingerprint.as_str())).collect();
    let removed = old_entries.iter().filter(|(k, _)| !now.contains(k)).map(|(_, e)| (*e).clone()).collect();
    let lost_triage = carried
        .map(|c| c.iter().filter(|t| !now.contains(&(t.pl, t.fingerprint.as_str()))).cloned().collect())
        .unwrap_or_default();
    let skeleton_version = skeleton_version_of(&params.module)
        .ok_or_else(|| format!("module {:?} has no gate (gated modules: {GATE_MODULES:?})", params.module))?;
    let baseline = Baseline {
        format_version: FORMAT_VERSION,
        skeleton_version,
        params_fingerprint: params.fingerprint(),
        params,
        entries_fingerprint: entries_fingerprint(&entries),
        entries,
        carried_triage: None,
    };
    Ok((baseline, UpdateSummary { added, removed, kept, lost_triage }))
}

/// Threads to run the gate on: the machine's available parallelism.
pub fn default_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}
