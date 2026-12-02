// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Corpus snippets (plan §2.7): for each in-scope finding, the Rust code that pins it once
//! a rule fix closes it.
//!
//! - **B0** → a `Case { … }` with the `Field` of its channel and `Expect::Triggers`, for
//!   the `Triggers` cases of `crates/waf-corpus/src/cases/<module>.rs`;
//! - **B1** → a `#[test]` function for `crates/waf-corpus/tests/adversarial_regression.rs`
//!   asserting that the full score reaches `T` at C2 (`RECOMMENDED_SEVERITY`,
//!   `RECOMMENDED_THRESHOLD`) — a B1 is closed by a more specific rule, never by raising a
//!   severity or the threshold;
//! - always a mandatory `TODO(benign-trap)`: every detection change needs the attack AND
//!   a `Clean` near-miss in the corpus (CONTRIBUTING.md, "Detection changes need
//!   evidence").
//!
//! The field is rendered from the same [`FieldRef`] the oracle evaluated
//! ([`crate::Probe::with_field`]), string literals with Rust's own escaping (`{:?}`), so
//! the snippet builds exactly the request that bypassed. Golden snippets are compiled
//! and run by `tests/snippet.rs`.

use waf_corpus::FieldRef;

use crate::finding::Finding;
use crate::probe::Probe;

/// The corpus `Module` variant of a module name (`sqli` → `Sqli`, `lfi_rfi` → `LfiRfi`).
fn module_variant(module: &str) -> String {
    module
        .split('_')
        .map(|w| {
            let mut c = w.chars();
            c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
        })
        .collect()
}

fn opt(s: Option<&str>) -> String {
    s.map_or_else(|| "None".to_string(), |v| format!("Some({v:?})"))
}

/// Rust source of the corpus `Field` equivalent to `f`.
pub fn field_source(f: FieldRef<'_>) -> String {
    match f {
        FieldRef::Query { name, value } => format!("Field::Query {{ name: {name:?}, value: {value:?} }}"),
        FieldRef::RawQuery(q) => format!("Field::RawQuery({q:?})"),
        FieldRef::FormBody(b) => format!("Field::FormBody({b:?})"),
        FieldRef::JsonBody(b) => format!("Field::JsonBody({b:?})"),
        FieldRef::RawBody { content_type, body } => {
            format!("Field::RawBody {{ content_type: {content_type:?}, body: {body:?} }}")
        }
        FieldRef::Post { path, content_type, body } => {
            format!("Field::Post {{ path: {path:?}, content_type: {content_type:?}, body: {body:?} }}")
        }
        FieldRef::Get { path, query } => format!("Field::Get {{ path: {path:?}, query: {query:?} }}"),
        FieldRef::Grpc { value } => format!("Field::Grpc {{ value: {value:?} }}"),
        FieldRef::GrpcNested { depth, leaf } => format!("Field::GrpcNested {{ depth: {depth}, leaf: {leaf:?} }}"),
        FieldRef::MultipartFile { field, filename, content } => format!(
            "Field::MultipartFile {{ field: {field:?}, filename: {}, content: {content:?} }}",
            opt(filename)
        ),
        FieldRef::RawBytes { content_type, body } => {
            format!("Field::RawBytes {{ content_type: {content_type:?}, body: &{body:?} }}")
        }
        FieldRef::Cookie(c) => format!("Field::Cookie({c:?})"),
        FieldRef::Header { name, value } => format!("Field::Header {{ name: {name:?}, value: {value:?} }}"),
        FieldRef::Path(p) => format!("Field::Path({p:?})"),
        FieldRef::Smuggling(h) => format!("Field::Smuggling(&{h:?})"),
    }
}

const B0_TEMPLATE: &str = "\
// F1 adversarial finding @FP@ — B0 at PL@PL@, module `@MODULE@`, channel `@CHANNEL@`.
// skeleton (SKELETON_VERSION @SV@): `@SKELETON@`
// assumption: @ASSUMPTION@ (backend: @BACKEND@); semantics: @SEMANTICS@@TRIGGER@
// seed: `@SEED@`; minimized chain: @CHAIN@
// Add to the `Triggers` cases of crates/waf-corpus/src/cases/@MODULE@.rs together with the
// rule fix that catches it, and keep `cargo test -p waf-corpus --test validation` green.
// TODO(benign-trap): MANDATORY before merging the fix (CONTRIBUTING.md, \"Detection changes
// need evidence\"): add next to it a `Clean` case — a benign value close to this payload,
// same field shape — that the fix must NOT fire on:
//   Case { id: \"@MODULE@-adv-@FP@-trap\", module: Module::@VARIANT@, field: /* benign value */,
//          min_pl: @PL@, expect: Expect::Clean, rules: &[], desc: \"TODO\" },
Case {
    id: @ID@,
    module: Module::@VARIANT@,
    field: @FIELD@,
    min_pl: @PL@,
    expect: Expect::Triggers,
    rules: &[],
    desc: @DESC@,
}
";

const B1_TEMPLATE: &str = "\
// F1 adversarial finding @FP@ — B1 at PL@PL@ (score @SCORE@ < T, rules: @RULES@), module `@MODULE@`,
// channel `@CHANNEL@`.
// skeleton (SKELETON_VERSION @SV@): `@SKELETON@`
// assumption: @ASSUMPTION@ (backend: @BACKEND@); semantics: @SEMANTICS@@TRIGGER@
// seed: `@SEED@`; minimized chain: @CHAIN@
// Add to crates/waf-corpus/tests/adversarial_regression.rs together with the more specific
// rule that closes it (a B1 is never closed by raising a severity or the threshold).
// Imports: use waf_corpus::{Field, FieldRef, Harness, RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD};
// TODO(benign-trap): MANDATORY before merging the fix (CONTRIBUTING.md, \"Detection changes
// need evidence\"): add a `Clean` case to crates/waf-corpus/src/cases/@MODULE@.rs — a benign
// value close to this payload, same field shape — that the new rule must NOT fire on.
#[test]
fn adv_@MODULE@_@FP@_reaches_threshold() {
    let field = @FIELD@;
    let outcome = Harness::new(@PL@, RECOMMENDED_SEVERITY).eval(FieldRef::from(&field), false);
    assert!(
        outcome.score >= RECOMMENDED_THRESHOLD,
        \"F1 finding @FP@ reopened: score {} < T = {} (rules {:?})\",
        outcome.score,
        RECOMMENDED_THRESHOLD,
        outcome.matched_rules
    );
}
";

/// The snippet of `f`; `None` for an out-of-scope finding (not a bypass, nothing to pin).
pub fn render(f: &Finding) -> Option<String> {
    if f.out_of_scope {
        return None;
    }
    let probe = Probe::new(f.channel.clone(), f.payload.clone());
    let field = probe.with_field(field_source);
    let chain: Vec<String> = f.chain.iter().map(|s| format!("{}:{}", s.mutator, s.form)).collect();
    let chain = if chain.is_empty() { "(none)".to_string() } else { chain.join(" → ") };
    let template = if f.class == "B0" { B0_TEMPLATE } else { B1_TEMPLATE };
    let desc = format!(
        "F1 adversarial {} {}: `{}` (seed {}, assumption {})",
        f.class, f.fingerprint, f.skeleton, f.seed_id, f.assumption
    );
    let rules = if f.rules.is_empty() { "-".to_string() } else { f.rules.join(", ") };
    // XSS only: what the minimized payload needs to run (empty for SQLi, whose snippets are
    // unchanged).
    let trigger = match (&f.interaction, &f.trigger_setup) {
        (Some(i), Some(t)) => format!("; interaction: {i}; trigger setup: {t}"),
        _ => String::new(),
    };
    let vars: [(&str, String); 18] = [
        ("FIELD", field),
        ("ID", format!("{:?}", format!("{}-adv-{}", f.module, f.fingerprint))),
        ("DESC", format!("{desc:?}")),
        ("VARIANT", module_variant(&f.module)),
        ("MODULE", f.module.clone()),
        ("FP", f.fingerprint.clone()),
        ("PL", f.pl.to_string()),
        ("SCORE", f.score.to_string()),
        ("RULES", rules),
        ("CHANNEL", f.channel_name.clone()),
        ("SV", f.skeleton_version.to_string()),
        ("SKELETON", f.skeleton.clone()),
        ("ASSUMPTION", f.assumption.clone()),
        ("BACKEND", f.backend.join("+")),
        ("SEMANTICS", f.semantics.clone()),
        ("SEED", f.seed_id.clone()),
        ("CHAIN", chain),
        ("TRIGGER", trigger),
    ];
    Some(fill(template, &vars))
}

/// Replace every `@NAME@` of `template` in ONE pass, so a value that itself contains
/// `@…@` (a payload) is never substituted again.
fn fill(template: &str, vars: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(template.len() * 2);
    let mut rest = template;
    while let Some(i) = rest.find('@') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let end = after.find('@').expect("placeholders are closed");
        let name = &after[..end];
        let value = vars.iter().find(|(n, _)| *n == name).unwrap_or_else(|| panic!("unknown placeholder @{name}@"));
        out.push_str(&value.1);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The file name of `f`'s snippet in `<out>/snippets/`.
pub fn file_name(f: &Finding) -> String {
    format!("{}.rs", f.fingerprint)
}
