// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// F1 adversarial finding 433e98515a258bd5 — B0 at PL1, module `sqli`, channel `query:id`.
// skeleton (SKELETON_VERSION 3): `union CMT_BLOCK select I`
// assumption: none (backend: none); semantics: exact
// seed: `sqli-union-select-query`; minimized chain: s6-block-comment:block
// Add to the `Triggers` cases of crates/waf-corpus/src/cases/sqli.rs together with the
// rule fix that catches it, and keep `cargo test -p waf-corpus --test validation` green.
// TODO(benign-trap): MANDATORY before merging the fix (CONTRIBUTING.md, "Detection changes
// need evidence"): add next to it a `Clean` case — a benign value close to this payload,
// same field shape — that the fix must NOT fire on:
//   Case { id: "sqli-adv-433e98515a258bd5-trap", module: Module::Sqli, field: /* benign value */,
//          min_pl: 1, expect: Expect::Clean, rules: &[], desc: "TODO" },
Case {
    id: "sqli-adv-433e98515a258bd5",
    module: Module::Sqli,
    field: Field::Query { name: "id", value: "UNION/**/SELECT username" },
    min_pl: 1,
    expect: Expect::Triggers,
    rules: &[],
    desc: "F1 adversarial B0 433e98515a258bd5: `union CMT_BLOCK select I` (seed sqli-union-select-query, assumption none)",
}
