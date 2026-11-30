// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Seed loader: valid files, clear errors, duplicate ids, the corpus import.

use std::path::{Path, PathBuf};

use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::seeds::{import_corpus, load, parse_str, SeedError, DEFAULT_QUERY_PARAM};
use waf_adversarial::Channel;

const VALID: &str = r#"
[[seed]]
id = "t-union"
module = "sqli"
family = "union"
payload = "1 UNION SELECT 1,2"
context = "numeric"
dialects = ["mysql"]
min_pl = 1
source = "manual"
"#;

fn file() -> &'static Path {
    Path::new("t.toml")
}

#[test]
fn parses_a_valid_seed_into_the_query_channel() {
    let seeds = parse_str(VALID, file()).unwrap();
    assert_eq!(seeds.len(), 1);
    let s = &seeds[0];
    assert_eq!((s.id.as_str(), s.family.as_str(), s.min_pl, s.source.as_str()), ("t-union", "union", 1, "manual"));
    assert_eq!(s.probe.channel, Channel::query(DEFAULT_QUERY_PARAM));
    assert_eq!(s.probe.payload, "1 UNION SELECT 1,2");
    assert_eq!(s.dialects, ["mysql"]);
}

#[test]
fn missing_field_is_named() {
    let text = VALID.replace("payload = \"1 UNION SELECT 1,2\"\n", "");
    let err = parse_str(&text, file()).unwrap_err();
    assert!(matches!(err, SeedError::Parse { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(msg.starts_with("t.toml: ") && msg.contains("missing field `payload`"), "{msg}");
}

#[test]
fn unknown_field_is_rejected() {
    let text = VALID.replace("min_pl = 1", "min_pl = 1\nchanel = \"query\"");
    let msg = parse_str(&text, file()).unwrap_err().to_string();
    assert!(msg.contains("unknown field `chanel`"), "{msg}");
}

#[test]
fn invalid_values_are_explained() {
    let cases = [
        (VALID.replace("min_pl = 1", "min_pl = 4"), "`min_pl` must be 1..=3"),
        (VALID.replace("source = \"manual\"", "source = \"somewhere\""), "`source`"),
        (VALID.replace("module = \"sqli\"", "module = \"sqlx\""), "unknown `module` \"sqlx\""),
        (VALID.replace("payload = \"1 UNION SELECT 1,2\"", "payload = \"\""), "`payload` is empty"),
    ];
    for (text, needle) in cases {
        let err = parse_str(&text, file()).unwrap_err();
        assert!(matches!(err, SeedError::Invalid { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("seed \"t-union\"") && msg.contains(needle), "{msg}");
    }
}

/// A scratch directory unique to this test process, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("waf-adversarial-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn duplicate_id_across_files_is_rejected() {
    let dir = TempDir::new("dup");
    std::fs::write(dir.0.join("a.toml"), VALID).unwrap();
    std::fs::write(dir.0.join("b.toml"), VALID).unwrap();
    let err = load(&dir.0, "sqli").unwrap_err();
    let SeedError::DuplicateId { id, first, second } = &err else { panic!("{err:?}") };
    assert_eq!(id, "t-union");
    assert!(first.ends_with("a.toml") && second.ends_with("b.toml"), "{err}");
}

#[test]
fn duplicate_of_a_corpus_case_is_rejected() {
    let dir = TempDir::new("dupcorpus");
    std::fs::write(dir.0.join("a.toml"), VALID.replace("t-union", "sqli-union-select-query")).unwrap();
    let err = load(&dir.0, "sqli").unwrap_err().to_string();
    assert!(err.contains("duplicate seed id \"sqli-union-select-query\"") && err.contains("the corpus"), "{err}");
}

#[test]
fn corpus_import_for_sqli_is_not_empty_and_keeps_channels() {
    let (seeds, skipped) = import_corpus("sqli");
    assert!(seeds.len() > 50, "only {} SQLi Triggers imported", seeds.len());
    assert!(seeds.iter().all(|s| s.module == "sqli" && s.source == format!("corpus:{}", s.id)));
    // Original channels are kept, not forced to Query.
    assert!(seeds.iter().any(|s| s.probe.channel == Channel::CookieRaw));
    assert!(seeds.iter().any(|s| s.probe.channel == Channel::Grpc));
    assert!(seeds.iter().any(|s| s.probe.channel == Channel::Path));
    // Only payload-less corpus fields can be skipped.
    for (id, why) in &skipped {
        assert!(why.0.starts_with("RawBytes: non-UTF-8"), "{id}: unexpected skip {why}");
    }
}

#[test]
fn shipped_seed_directory_loads() {
    let set = load(&default_seeds_dir(), "sqli").unwrap();
    let manual: Vec<_> = set.seeds.iter().filter(|s| !s.source.starts_with("corpus:")).collect();
    let families: Vec<_> = manual.iter().map(|s| s.family.as_str()).collect();
    for family in ["union", "tautology", "stacked", "time", "error-fn"] {
        assert!(families.contains(&family), "no `{family}` seed in seeds/sqli.toml");
    }
    assert!(set.seeds.len() > manual.len(), "corpus import missing");
}
