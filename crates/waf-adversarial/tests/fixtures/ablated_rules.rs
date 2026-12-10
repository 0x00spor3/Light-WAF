// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Ablated rule fixtures (F1 plan, Appendix A): detection rules in their state BEFORE
//! the M2 fixes (and before E-2), versioned here so the search engine (PR-4 / PR-6) can
//! be shown to REDISCOVER the PR-0 bypasses on a WAF that is vulnerable to them.
//!
//! Every literal below was extracted with `git show <rev>:<path>` (not copied from the
//! plan) and its blob checked with `git rev-parse <rev>:<path>`:
//! - `b282f37c9b538b35c3d068e37968049985bf6cb6` (`main`, 1.0.3):
//!   `crates/waf-detection/src/sqli.rs` = blob `6fe14a7cf07834dd497b16b1c5f5b3cf4e2dcd2b`,
//!   `crates/waf-detection/src/xss.rs`  = blob `d197c4729dc51e72469816675537707585a15239`
//!   (both equal to the blobs recorded in Appendix A);
//! - tag `v0.5.1` = commit `c929bdf64c64db068abf860e890e85f7ee92a302`:
//!   `crates/waf-detection/src/sqli.rs` = blob `2e6fb59ed2264a8dc60ad618292ba9ca04cd07b4`.
//! - `ff574e56f175fdc525c08c6c68df6f5f3cb35f10` (`main`, after PR-6c):
//!   `crates/waf-detection/src/xss.rs` = blob `badad739b1a9b42dd0d425c20812edde8264b1c5`
//!   (`xss-event-handler` unchanged since the family-3 commit `2dec683`, whose
//!   `xss.rs` is blob `85552e89f39baedf2075804ce57c9b6545dbbd6d`).
//! - `d7534b7390c4a7e02995f3a939db910b84cc585a` (`main`, 1.0.5):
//!   `crates/waf-detection/src/sqli.rs` = blob `4cb358ea478b87efb0724ba75896cc0c57f8469f`
//!   (`sqli-tautology-or` line 45 and `sqli-tautology-and` line 98, both byte-identical to
//!   the family-1 commit `65592c0`, whose `sqli.rs` is blob
//!   `fc7e3f3b8497fc942051a7ca4bf4bd0a4b6fe8d7`).
//! - `2cdd62fcde5d8ca4116bc7ed7a98d246f3a91e18` (`main`, 1.0.6, tag `v1.0.6`):
//!   `crates/waf-detection/src/sqli.rs` = blob `8fdde248e67612ca8915421fc6b0e6f33fe37f38`
//!   (`sqli-union-select` line 22, byte-identical to the family-2 commit `ea62158`, whose
//!   `sqli.rs` is blob `c2c86c4650bdd8dbd9c4524ab8d56e90897e3474`).
//!
//! The fixtures stay bound to these commits/blobs: they are the ORIGIN state, whatever
//! later fixes do to line numbers or blobs. Included by the tests with
//! `#[path = "fixtures/ablated_rules.rs"] mod ablated_rules;`.

#![allow(dead_code)] // each test file uses a subset

use waf_adversarial::ablated::{ablate, sqli_rules, xss_rules, AblatedRule};

/// A1 — `sqli-union-select` (Critical, PL1), `b282f37` `sqli.rs:15`.
/// PR-0 bypasses: `1 UNION(SELECT 1,2)`, `1 UNION DISTINCT SELECT 1,2` (B0 at PL1-3).
/// Fixed by M2 family 2 (`fix/sec-famiglia-2`, commit ea62158).
pub const A1_SQLI_UNION_SELECT: &str = r"(?i)\bunion\s+(?:all\s+)?select\b";

/// A2 — `sqli-tautology-or` (Critical, PL1), `b282f37` `sqli.rs:32`.
/// PR-0 bypasses: `' OR 'ab'='ab`, `' OR 2 BETWEEN 1 AND 3-- -` (B0 at PL1-3).
/// Fixed by M2 family 1 (`fix/sec-famiglia-1`, commit 65592c0).
pub const A2_SQLI_TAUTOLOGY_OR: &str = r#"(?i)\bor\s+(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)\s*=\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s+like\s+(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?))"#;

/// A3 — `xss-javascript-proto` (Critical, PL1), `b282f37` `xss.rs:29`. DATA ONLY in PR-2
/// (the XSS ablated oracle arrives with PR-6).
/// PR-0 bypass: ``<a href="javascript:alert`1`">x</a>`` (B0 at PL1, B1-inc at PL2-3).
/// Fixed by M2 family 4 (`fix/sec-famiglia-4`, commit 803025b).
pub const A3_XSS_JAVASCRIPT_PROTO: &str = r"(?i)javascript\s*:[^()]*[a-z_$][\w$]*\(";

/// A4 — `xss-event-handler` (Critical, PL1), `b282f37` `xss.rs:38`. DATA ONLY in PR-2.
/// PR-0 bypasses: `<body onpageshow=alert(1)>`, `<svg><animate onbegin=alert(1) …>`
/// (B0 at PL1, B1 at PL2-3). Fixed by M2 family 3 (`fix/sec-famiglia-3`, commit 2dec683).
pub const A4_XSS_EVENT_HANDLER: &str = r"(?i)\bon(?:error|load|click|auxclick|mouse\w+|pointer\w+|focus|blur|change|submit|key\w+|abort|drag\w+|drop|input|wheel|scroll|toggle|beforetoggle|select|reset|resize|contextmenu|animation\w+|transition\w+|play|pause|ended|canplay|copy|cut|paste)\s*=";

/// A6 — `xss-event-handler` (Critical, PL1) after M2 family 3, `ff574e5` `xss.rs:96` (blob
/// `badad739`; the rule is byte-identical to `2dec683`): list branch + tag branch, whose
/// attribute names use the CLOSED class `[a-z0-9_:.@#-]` and tag names `[a-z0-9:._-]`.
/// F1 bypass (PR-6c gate, XSS reference run `c317d8c1`): a filler attribute with a
/// character outside the class before an out-of-list handler (X1 `fill-name`,
/// skeleton `… ATTR_X on… = …`), B0 at PL1-3. Fixed by M2 family 3b
/// (`fix/sec-famiglia-3b`).
pub const A6_XSS_EVENT_HANDLER_F3: &str = r#"(?i)\bon(?:error|load|click|auxclick|mouse\w+|pointer\w+|focus|blur|change|submit|key\w+|abort|drag\w+|drop|input|wheel|scroll|toggle|beforetoggle|select|reset|resize|contextmenu|animation\w+|transition\w+|play|pause|ended|canplay|copy|cut|paste)\s*=|<[a-z][a-z0-9:._-]*[\s/]+(?:[a-z0-9_:.@#-]+(?:\s+(?:=\s*(?:"[^"]*"[\s/]*|'[^']*'[\s/]*|[^\s>"'][^\s>]*\s+)|/[\s/]*)?|=\s*(?:"[^"]*"[\s/]*|'[^']*'[\s/]*|[^\s>"'][^\s>]*\s+)|/[\s/]*))*on[a-z]{3,}\s*="#;

/// A7 — `sqli-tautology-or` (Critical, PL1) after M2 family 1, `d7534b7` `sqli.rs:45`
/// (blob `4cb358ea`; the rule is byte-identical to `65592c0`): the E-2 numeric branches
/// plus the family-1 breakout form (quote / `)` + `OR` / `||` + quoted string compared with
/// `=` `<>` `!=` `LIKE` `IN (`, or `BETWEEN`).
/// F1 bypasses (SQLi reference run `31890511`, `baseline/sqli.json` before family 6): an OR
/// followed by another CONSTANT predicate — `OR NOT 0`, `OR true`, `OR 1 IS NOT NULL`,
/// `OR NULL IS NULL`, `OR 1 IN(1)`, `OR(1)<(2)`, `'OR(1)=(1)`, `'OR'b'>'a`, `'||1=1`,
/// unanchored `OR 2 BETWEEN 1 AND 3` — B0 at PL1-3, assumption none or mysql.
/// Fixed by M2 family 6 (`fix/sec-famiglia-6`).
pub const A7_SQLI_TAUTOLOGY_OR_F1: &str = r#"(?i)(?:\bor\s+(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)\s*=\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s+like\s+(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?))|['"`)]\s*(?:or\b|\|\|)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`])))"#;

/// A7 (AND mirror) — `sqli-tautology-and` (Warning, PL2) after M2 family 1, `d7534b7`
/// `sqli.rs:98` (blob `4cb358ea`, byte-identical to `65592c0`). Ablated together with A7
/// when a test needs the whole pre-family-6 tautology state.
pub const A7_SQLI_TAUTOLOGY_AND_F1: &str = r#"(?i)(?:\band\s+(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)\s*=\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s+like\s+(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?))|['"`)]\s*(?:and\b|&&)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`])))"#;

/// A8 — `sqli-union-select` (Critical, PL1) after M2 family 2, `2cdd62f` `sqli.rs:22`
/// (blob `8fdde248`; the rule is byte-identical to `ea62158`): `UNION [ALL|DISTINCT]` +
/// whitespace + `SELECT` (keyword-only), or + ≤ 4 parentheses + `SELECT` + a projection.
/// F1 bypasses (SQLi reference run `3da1dc06`, `baseline/sqli.json` after family 6): the
/// other set operators `INTERSECT` / `EXCEPT` (46 of 46 baseline entries, 18 of 27
/// findings: `1 EXCEPT SELECT username,password FROM users-- -`), and `UNION` before
/// `VALUES` (2 findings: `1 UNION DISTINCT VALUES (1,2)`, `1 UNION ALL VALUES ROW(1,2)`)
/// — B0 at PL1-3, assumption postgres or mysql. Fixed by M2 family 7
/// (`fix/sec-famiglia-7`), which also adds the sibling rule [`F7_SET_OPERATOR_RULE`]:
/// [`table_a8`] drops it.
pub const A8_SQLI_UNION_SELECT_F2: &str = r#"(?i)\bunion(?:\s+(?:all|distinct))?(?:\s+select\b|\s*(?:\(\s*){1,4}select\b\s*(?:(?:all|distinct)\s+)?(?:[\d*@'"`(-]|null\b|[\w.$]+\s*(?:,|\(|\bfrom\b)))"#;

/// The rule M2 family 7 adds next to `sqli-union-select` (it did not exist before: the A8
/// state has no such rule).
pub const F7_SET_OPERATOR_RULE: &str = "sqli-set-operator";

/// Pre-E-2 `sqli-tautology-or` (Critical, PL1), tag `v0.5.1` (`c929bdf`) `sqli.rs:26`:
/// `=` only, integer or single-char operands.
/// Bypasses (EXTREME report E-2, not a PR-0 candidate; pinned as corpus cases
/// `sqli-tautology-lessthan` / `sqli-tautology-like`): `1 OR 1<2`, `1 OR 1 LIKE 1`.
/// Fixed in `v0.5.2` (commit 024cc22).
pub const PRE_E2_SQLI_TAUTOLOGY_OR: &str = r#"(?i)\bor\s+(?:\d+|['"`]?\w['"`]?)\s*=\s*(?:\d+|['"`]?\w['"`]?)"#;

/// A5 — `collapse_sql_block_comments`, `b282f37` `sqli.rs:175-201`, copied VERBATIM
/// (`pub(crate)` included). Block comments only: a LINE comment between keywords is not
/// a separator for it. PR-0 bypass: `1 UNION#x%0aSELECT 1,2` (raw query; B0 at PL1).
/// FIXED by M2 famiglia 5 (`4c3ac74`): the module now also collapses a line comment
/// followed by a line break (`collapse_sql_line_comments`, applied after this one by
/// `collapse_sql_comments`). A5 stays the PRE-FIX state: used alone, this block-only
/// collapse keeps the line-comment gap open. The function itself is still byte-identical
/// to `main` (`f752e12`) `waf-detection/src/sqli.rs:278-304`.
pub(crate) fn collapse_sql_block_comments(s: &str) -> Option<String> {
    if !s.contains("/*") {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    let mut changed = false;
    while let Some(start) = rest.find("/*") {
        match rest[start + 2..].find("*/") {
            Some(end_rel) => {
                out.push_str(&rest[..start]);
                out.push(' '); // the comment becomes a single token separator
                rest = &rest[start + 2 + end_rel + 2..];
                changed = true;
            }
            None => {
                // Unterminated `/*` comments out the remainder → not a token separator
                // (and invalid/inert SQL). Keep it verbatim.
                out.push_str(rest);
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// `SQLI_RULES` (current) with `sqli-union-select` ablated to A1.
pub fn table_a1() -> Vec<AblatedRule> {
    ablate(&sqli_rules(), "sqli-union-select", A1_SQLI_UNION_SELECT)
}

/// `SQLI_RULES` (current) with `sqli-tautology-or` ablated to A2.
pub fn table_a2() -> Vec<AblatedRule> {
    ablate(&sqli_rules(), "sqli-tautology-or", A2_SQLI_TAUTOLOGY_OR)
}

/// `XSS_RULES` (current) with `xss-javascript-proto` ablated to A3 (call branch only).
pub fn table_a3() -> Vec<AblatedRule> {
    ablate(&xss_rules(), "xss-javascript-proto", A3_XSS_JAVASCRIPT_PROTO)
}

/// `XSS_RULES` (current) with `xss-event-handler` ablated to A4 (list branch only).
pub fn table_a4() -> Vec<AblatedRule> {
    ablate(&xss_rules(), "xss-event-handler", A4_XSS_EVENT_HANDLER)
}

/// `XSS_RULES` (current) with `xss-event-handler` ablated to A6 (the family-3 rule).
pub fn table_a6() -> Vec<AblatedRule> {
    ablate(&xss_rules(), "xss-event-handler", A6_XSS_EVENT_HANDLER_F3)
}

/// `SQLI_RULES` (current) with `sqli-tautology-or` and `sqli-tautology-and` ablated to A7
/// (their state after family 1, before family 6).
pub fn table_a7() -> Vec<AblatedRule> {
    let or = ablate(&sqli_rules(), "sqli-tautology-or", A7_SQLI_TAUTOLOGY_OR_F1);
    ablate(&or, "sqli-tautology-and", A7_SQLI_TAUTOLOGY_AND_F1)
}

/// `SQLI_RULES` (current) in its state before M2 family 7: `sqli-union-select` ablated to
/// A8 and the family-7 sibling rule ([`F7_SET_OPERATOR_RULE`]) left out. Removing a rule
/// that is not in the table is a no-op, so the fixture is the same before and after the
/// fix (the engine-sanity test asserts the rule exists on the current table).
pub fn table_a8() -> Vec<AblatedRule> {
    let mut t = ablate(&sqli_rules(), "sqli-union-select", A8_SQLI_UNION_SELECT_F2);
    t.retain(|r| r.id != F7_SET_OPERATOR_RULE);
    t
}

/// `SQLI_RULES` (current) with `sqli-tautology-or` ablated to its pre-E-2 form.
pub fn table_pre_e2() -> Vec<AblatedRule> {
    ablate(&sqli_rules(), "sqli-tautology-or", PRE_E2_SQLI_TAUTOLOGY_OR)
}
