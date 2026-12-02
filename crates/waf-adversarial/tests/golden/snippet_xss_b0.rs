// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// F1 adversarial finding ad573d01b889b3de — B0 at PL1, module `xss`, channel `query:id`.
// skeleton (SKELETON_VERSION 1): `<img src onpageshow = [fetch ( name )] >`
// assumption: none (backend: none); semantics: exact; interaction: none; trigger setup: missing
// seed: `xss-seed-eh-img-onerror-fetch`; minimized chain: x1-event-handler:onpageshow
// Add to the `Triggers` cases of crates/waf-corpus/src/cases/xss.rs together with the
// rule fix that catches it, and keep `cargo test -p waf-corpus --test validation` green.
// TODO(benign-trap): MANDATORY before merging the fix (CONTRIBUTING.md, "Detection changes
// need evidence"): add next to it a `Clean` case — a benign value close to this payload,
// same field shape — that the fix must NOT fire on:
//   Case { id: "xss-adv-ad573d01b889b3de-trap", module: Module::Xss, field: /* benign value */,
//          min_pl: 1, expect: Expect::Clean, rules: &[], desc: "TODO" },
Case {
    id: "xss-adv-ad573d01b889b3de",
    module: Module::Xss,
    field: Field::Query { name: "id", value: "<img src onpageshow=fetch(name)>" },
    min_pl: 1,
    expect: Expect::Triggers,
    rules: &[],
    desc: "F1 adversarial B0 ad573d01b889b3de: `<img src onpageshow = [fetch ( name )] >` (seed xss-seed-eh-img-onerror-fetch, assumption none)",
}
