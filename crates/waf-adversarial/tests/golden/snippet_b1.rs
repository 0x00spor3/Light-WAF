// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// F1 adversarial finding bd59ac54f03992e3 — B1 at PL2 (score 3 < T, rules: sqli-quote-comment), module `sqli`,
// channel `cookie:id`.
// skeleton (SKELETON_VERSION 2): `S_END or N < N CMT_LINE`
// assumption: none (backend: none); semantics: exact
// seed: `sqli-seed-tautology`; minimized chain: s10-channel:cookie
// Add to crates/waf-corpus/tests/adversarial_regression.rs together with the more specific
// rule that closes it (a B1 is never closed by raising a severity or the threshold).
// Imports: use waf_corpus::{Field, FieldRef, Harness, RECOMMENDED_SEVERITY, RECOMMENDED_THRESHOLD};
// TODO(benign-trap): MANDATORY before merging the fix (CONTRIBUTING.md, "Detection changes
// need evidence"): add a `Clean` case to crates/waf-corpus/src/cases/sqli.rs — a benign
// value close to this payload, same field shape — that the new rule must NOT fire on.
#[test]
fn adv_sqli_bd59ac54f03992e3_reaches_threshold() {
    let field = Field::Cookie("id=' OR 1<2-- -");
    let outcome = Harness::new(2, RECOMMENDED_SEVERITY).eval(FieldRef::from(&field), false);
    assert!(
        outcome.score >= RECOMMENDED_THRESHOLD,
        "F1 finding bd59ac54f03992e3 reopened: score {} < T = {} (rules {:?})",
        outcome.score,
        RECOMMENDED_THRESHOLD,
        outcome.matched_rules
    );
}
