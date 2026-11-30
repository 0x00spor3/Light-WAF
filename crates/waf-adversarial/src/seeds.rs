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
//!
//! A file may also hold `[[corpus_context]]` entries: a reviewed injection context for
//! an imported corpus seed the lexer's grammar alone cannot settle ([`ContextOverride`],
//! validated by [`load`], applied by the search's seed preparation).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use waf_corpus::{cases, Expect};

use crate::prepare::extract_value;
use crate::probe::{Channel, Probe, UnsupportedField};
use crate::sql_lex::{lex, lex_auto, plausible, LexContext};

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

/// A seed file holds `[[seed]]` entries, `[[corpus_context]]` entries, or both.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedFile {
    #[serde(default)]
    seed: Vec<SeedEntry>,
    #[serde(default)]
    corpus_context: Vec<ContextEntry>,
}

/// An explicit injection context for an IMPORTED corpus seed whose context the lexer's
/// grammar cannot settle on its own (`lex_auto` → `Unknown`). Reviewed like any seed:
/// `reason` says why the context is determinable without guessing.
///
/// ```toml
/// [[corpus_context]]
/// case = "sqli-taut-str-multichar"   # the corpus case id
/// module = "sqli"
/// context = "string-single"          # numeric | string-single | string-double | order-by
/// reason = "closes the app's ' and ends inside a ' string the app closes"
/// ```
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextEntry {
    case: String,
    module: String,
    context: String,
    reason: String,
}

/// A validated `[[corpus_context]]` entry (see [`load`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextOverride {
    /// Corpus case id (= the imported seed's id).
    pub case: String,
    pub module: String,
    pub context: String,
    pub reason: String,
    /// The file it was read from (for messages).
    pub file: String,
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

/// Parse one seed file's text (its `[[seed]]` entries). `file` is only used in error
/// messages.
pub fn parse_str(text: &str, file: &Path) -> Result<Vec<Seed>, SeedError> {
    parse_file(text, file).map(|(seeds, _)| seeds)
}

/// Parse one seed file's `[[seed]]` and `[[corpus_context]]` entries. The context
/// entries are only checked for shape here; [`load`] checks them against the corpus.
fn parse_file(text: &str, file: &Path) -> Result<(Vec<Seed>, Vec<ContextOverride>), SeedError> {
    let parsed: SeedFile = toml::from_str(text)
        .map_err(|e| SeedError::Parse { file: file.to_path_buf(), message: e.to_string().trim_end().to_string() })?;
    let known_modules = corpus_module_names();
    let mut contexts = Vec::with_capacity(parsed.corpus_context.len());
    for e in parsed.corpus_context {
        let invalid = |message: String| SeedError::Invalid { file: file.to_path_buf(), id: e.case.clone(), message };
        if !known_modules.contains(&e.module.as_str()) {
            return Err(invalid(format!("unknown `module` {:?} (corpus modules: {known_modules:?})", e.module)));
        }
        if LexContext::from_seed_context(&e.context).is_none() {
            return Err(invalid(format!(
                "`context` {:?} must be numeric, string-single, string-double or order-by",
                e.context
            )));
        }
        if e.reason.trim().is_empty() {
            return Err(invalid("`reason` is empty: say why the context is determinable".into()));
        }
        contexts.push(ContextOverride {
            case: e.case,
            module: e.module,
            context: e.context,
            reason: e.reason,
            file: file.display().to_string(),
        });
    }
    let seeds = parse_seeds(parsed.seed, file)?;
    Ok((seeds, contexts))
}

fn parse_seeds(entries: Vec<SeedEntry>, file: &Path) -> Result<Vec<Seed>, SeedError> {
    let known_modules = corpus_module_names();
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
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
    /// Validated `[[corpus_context]]` entries of the module, by case id. They are NOT
    /// written into [`Seed::context`] (an imported seed stays as imported): the search's
    /// seed preparation applies them (`crate::prepare`).
    pub contexts: BTreeMap<String, ContextOverride>,
}

impl SeedSet {
    /// The explicit context for `seed`: its own `context` when it names one, else a
    /// `[[corpus_context]]` override, else `None` (left to the lexer's grammar).
    pub fn context_of(&self, seed: &Seed) -> Option<LexContext> {
        LexContext::from_seed_context(&seed.context)
            .or_else(|| self.contexts.get(&seed.id).and_then(|c| LexContext::from_seed_context(&c.context)))
    }
}

/// Load the `module` seeds of every `*.toml` in `dir`, then import the module's corpus
/// `Triggers`. Ids must be unique across all of them.
///
/// `[[corpus_context]]` entries of the module are checked against the import, so an
/// override can never silently mean nothing or overrule the grammar: the case must be an
/// imported seed whose own context is not explicit, the lexer alone must NOT settle its
/// (extracted, `crate::prepare::extract_value`) payload (`lex_auto` → `Unknown`), and
/// the payload must be a grammatically possible injection in the stated context
/// ([`plausible`]). One entry per case.
pub fn load(dir: &Path, module: &str) -> Result<SeedSet, SeedError> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| SeedError::Io { file: dir.to_path_buf(), message: e.to_string() })?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();

    let mut seeds = Vec::new();
    let mut overrides = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file)
            .map_err(|e| SeedError::Io { file: file.clone(), message: e.to_string() })?;
        let (file_seeds, file_contexts) = parse_file(&text, file)?;
        seeds.extend(file_seeds.into_iter().filter(|s| s.module == module).map(|s| (file.display().to_string(), s)));
        overrides.extend(file_contexts.into_iter().filter(|c| c.module == module));
    }
    let (imported, skipped) = import_corpus(module);
    seeds.extend(imported.into_iter().map(|s| ("the corpus".to_string(), s)));

    let mut origin_of: BTreeMap<String, String> = BTreeMap::new();
    for (origin, seed) in &seeds {
        if let Some(first) = origin_of.insert(seed.id.clone(), origin.clone()) {
            return Err(SeedError::DuplicateId { id: seed.id.clone(), first, second: origin.clone() });
        }
    }

    let mut contexts: BTreeMap<String, ContextOverride> = BTreeMap::new();
    for c in overrides {
        let invalid = |message: String| SeedError::Invalid { file: PathBuf::from(&c.file), id: c.case.clone(), message };
        let Some((_, seed)) = seeds.iter().find(|(_, s)| s.id == c.case && s.source.starts_with("corpus:")) else {
            return Err(invalid(format!("no imported corpus `{module}` seed has this id (stale entry?)")));
        };
        if LexContext::from_seed_context(&seed.context).is_some() {
            return Err(invalid(format!("the seed already states context {:?}", seed.context)));
        }
        let probe = match extract_value(&seed.probe) {
            Ok(Some(value)) => value,
            Ok(None) => seed.probe.clone(),
            Err(why) => return Err(invalid(format!("no SQL value to lex ({why}): a context would mean nothing"))),
        };
        let (resolved, _) = lex_auto(&probe.payload);
        if resolved != LexContext::Unknown {
            return Err(invalid(format!(
                "not needed: the grammar alone reads {:?} as {resolved}; drop the entry",
                probe.payload
            )));
        }
        let ctx = LexContext::from_seed_context(&c.context).expect("checked by parse_file");
        if !plausible(&lex(&probe.payload, ctx), ctx) {
            return Err(invalid(format!("{:?} is not a possible injection in context {}", probe.payload, c.context)));
        }
        if let Some(first) = contexts.insert(c.case.clone(), c.clone()) {
            return Err(invalid(format!("second `[[corpus_context]]` entry (first in {})", first.file)));
        }
    }
    Ok(SeedSet { seeds: seeds.into_iter().map(|(_, s)| s).collect(), skipped, contexts })
}
