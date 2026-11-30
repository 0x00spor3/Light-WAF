// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Seeds (plan §2.10): hand-written `seeds/*.toml` plus an automatic import of every
//! `Triggers` case of the module from the corpus, so the corpus and the seeds never
//! diverge. TOML seeds are injected in the `Query` channel (`?id=<payload>`); imported
//! seeds keep the corpus case's original channel ([`Probe::from_corpus_field`]).
//!
//! ```toml
//! [[seed]]
//! id = "sqli-union-basic"
//! module = "sqli"
//! family = "union"            # union | tautology | stacked | time | error-fn | ...
//! payload = "1 UNION SELECT username,password FROM users-- -"
//! context = "numeric"         # numeric | string-single | string-double | order-by | ...
//! dialects = ["mysql", "postgres"]
//! min_pl = 1
//! source = "manual"           # corpus:<id> | pentest:<id> | manual | llm:<model>@<date>
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use waf_corpus::{cases, Expect};

use crate::probe::{Channel, Probe, UnsupportedField};

/// Query parameter name TOML seeds are injected under.
pub const DEFAULT_QUERY_PARAM: &str = "id";

/// A seed payload ready to be evaluated / mutated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    /// Unique across every loaded file and the corpus import.
    pub id: String,
    /// Target module (`Module::name`: `"sqli"`, `"xss"`, …).
    pub module: String,
    /// Attack family (`union`, `tautology`, …); `"corpus"` for imported seeds.
    pub family: String,
    /// Channel + payload.
    pub probe: Probe,
    /// Injection context (`numeric`, `string-single`, …); `"unknown"` for imported seeds.
    pub context: String,
    /// Backend dialects the payload is valid for; empty = not stated (imported seeds).
    pub dialects: Vec<String>,
    /// Lowest paranoia level the seed is meaningful at.
    pub min_pl: u8,
    /// Provenance: `corpus:<id>` | `pentest:<id>` | `manual` | `llm:<model>@<date>`.
    pub source: String,
}

/// Why loading seeds failed. Every variant names the file (or the corpus) and the seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedError {
    /// Unreadable file.
    Io { file: PathBuf, message: String },
    /// TOML syntax error, missing field, unknown field, wrong type (from the parser,
    /// which names the field and the position).
    Parse { file: PathBuf, message: String },
    /// A field is present but its value is not acceptable.
    Invalid { file: PathBuf, id: String, message: String },
    /// The same id twice (across files and the corpus import).
    DuplicateId { id: String, first: String, second: String },
}

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeedError::Io { file, message } => write!(f, "{}: cannot read: {message}", file.display()),
            SeedError::Parse { file, message } => write!(f, "{}: {message}", file.display()),
            SeedError::Invalid { file, id, message } => {
                write!(f, "{}: seed {id:?}: {message}", file.display())
            }
            SeedError::DuplicateId { id, first, second } => {
                write!(f, "duplicate seed id {id:?}: defined in {first} and again in {second}")
            }
        }
    }
}

impl std::error::Error for SeedError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedFile {
    seed: Vec<SeedEntry>,
}

/// Every field is required: a seed without provenance or PL is not reviewable.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedEntry {
    id: String,
    module: String,
    family: String,
    payload: String,
    context: String,
    dialects: Vec<String>,
    min_pl: u8,
    source: String,
}

/// Parse one seed file's text. `file` is only used in error messages.
pub fn parse_str(text: &str, file: &Path) -> Result<Vec<Seed>, SeedError> {
    let parsed: SeedFile = toml::from_str(text)
        .map_err(|e| SeedError::Parse { file: file.to_path_buf(), message: e.to_string().trim_end().to_string() })?;
    let known_modules = corpus_module_names();
    let mut out = Vec::with_capacity(parsed.seed.len());
    for e in parsed.seed {
        let invalid = |message: String| SeedError::Invalid { file: file.to_path_buf(), id: e.id.clone(), message };
        if e.id.trim().is_empty() {
            return Err(invalid("`id` is empty".into()));
        }
        if e.payload.is_empty() {
            return Err(invalid("`payload` is empty".into()));
        }
        if e.family.trim().is_empty() {
            return Err(invalid("`family` is empty".into()));
        }
        if !known_modules.contains(&e.module.as_str()) {
            return Err(invalid(format!("unknown `module` {:?} (corpus modules: {known_modules:?})", e.module)));
        }
        if !(1..=3).contains(&e.min_pl) {
            return Err(invalid(format!("`min_pl` must be 1..=3, got {}", e.min_pl)));
        }
        if !valid_source(&e.source) {
            return Err(invalid(format!(
                "`source` {:?} must be `corpus:<id>`, `pentest:<id>`, `manual` or `llm:<model>@<date>`",
                e.source
            )));
        }
        out.push(Seed {
            probe: Probe::new(Channel::query(DEFAULT_QUERY_PARAM), e.payload),
            id: e.id,
            module: e.module,
            family: e.family,
            context: e.context,
            dialects: e.dialects,
            min_pl: e.min_pl,
            source: e.source,
        });
    }
    Ok(out)
}

fn valid_source(s: &str) -> bool {
    let tagged = |prefix: &str| s.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty());
    s == "manual" || tagged("corpus:") || tagged("pentest:") || tagged("llm:")
}

fn corpus_module_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = cases::all().iter().map(|c| c.module.name()).collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// Every `Triggers` case of `module` in the corpus, as seeds keeping the case's channel.
/// The module is the case's own `module` field (the corpus metrics bucket), not an id
/// prefix. Cases with no text payload are returned separately with the reason.
pub fn import_corpus(module: &str) -> (Vec<Seed>, Vec<(String, UnsupportedField)>) {
    let mut seeds = Vec::new();
    let mut skipped = Vec::new();
    for case in cases::all() {
        if case.module.name() != module || case.expect != Expect::Triggers {
            continue;
        }
        match Probe::from_corpus_field(&case.field) {
            Ok(probe) => seeds.push(Seed {
                id: case.id.to_string(),
                module: module.to_string(),
                family: "corpus".to_string(),
                probe,
                context: "unknown".to_string(),
                dialects: Vec::new(),
                min_pl: case.min_pl,
                source: format!("corpus:{}", case.id),
            }),
            Err(why) => skipped.push((case.id.to_string(), why)),
        }
    }
    (seeds, skipped)
}

/// What [`load`] produced.
#[derive(Debug, Clone)]
pub struct SeedSet {
    /// TOML seeds (files sorted by name, file order kept) followed by the corpus import.
    pub seeds: Vec<Seed>,
    /// Corpus `Triggers` of the module that could not become seeds, with the reason.
    pub skipped: Vec<(String, UnsupportedField)>,
}

/// Load the `module` seeds of every `*.toml` in `dir`, then import the module's corpus
/// `Triggers`. Ids must be unique across all of them.
pub fn load(dir: &Path, module: &str) -> Result<SeedSet, SeedError> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| SeedError::Io { file: dir.to_path_buf(), message: e.to_string() })?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();

    let mut seeds = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file)
            .map_err(|e| SeedError::Io { file: file.clone(), message: e.to_string() })?;
        seeds.extend(parse_str(&text, file)?.into_iter().filter(|s| s.module == module).map(|s| (file.display().to_string(), s)));
    }
    let (imported, skipped) = import_corpus(module);
    seeds.extend(imported.into_iter().map(|s| ("the corpus".to_string(), s)));

    let mut origin_of: BTreeMap<String, String> = BTreeMap::new();
    for (origin, seed) in &seeds {
        if let Some(first) = origin_of.insert(seed.id.clone(), origin.clone()) {
            return Err(SeedError::DuplicateId { id: seed.id.clone(), first, second: origin.clone() });
        }
    }
    Ok(SeedSet { seeds: seeds.into_iter().map(|(_, s)| s).collect(), skipped })
}
