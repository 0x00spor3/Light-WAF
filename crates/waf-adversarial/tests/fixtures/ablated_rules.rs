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
//! - `15fac50dbabc7b1db5dc3b47b19beb571b122b6d` (`main`, after family 7 and the F1 `--` fix):
//!   `crates/waf-detection/src/sqli.rs` = blob `86199ddfb41e5b52f3847a7adf439bcb52809db5`
//!   (the same as the family-7 commit `746e49c`; both tautology rules are byte-identical
//!   to the family-6 commit `40bdf7c`, blob `8fdde248e67612ca8915421fc6b0e6f33fe37f38`).
//! - `cf687a2995e159aed797ae7a3e101927bf019f4e` (`main`, after family 8):
//!   `crates/waf-detection/src/sqli.rs` = blob `c9134462c105d6e6865aea46f73c14991b6396e5`
//!   (the same as the family-8 commit `0eeefbe`). Its rules are `concat!` of the shared
//!   macros (`sql_number!`, …): the A10 constants are the expanded patterns, as `SQLI_RULES`
//!   holds them at that commit.
//! - `677bd8bca729f3bada84bfac5da2774bd5e250ab` (`main`, 1.0.7, after family 9):
//!   `crates/waf-detection/src/sqli.rs` = blob `ffa99c569cc2ae45bb5d9464351f478fbb70001e`
//!   (the same as the family-9 commit `cbefd89`). As for A10, the A11 constants are the
//!   expanded patterns, as `SQLI_RULES` holds them at that commit.
//! - `3151186c32e07b1aab91c6cd49d809ec730a0d57` (`main`, after M2-P1):
//!   `crates/waf-detection/src/sqli.rs` = blob `6c183d87e9fda6a06f263e0f344599db236cc093`
//!   (the same as the M2-P1 commit `93822e6`). The A12 constants are the expanded patterns,
//!   as `SQLI_RULES` holds them at that commit.
//! - `0a4052ab4900690dc5a26a6a8baeb3f69ec1b323` (`main`, after FUZZ-SHRINK-S11):
//!   `crates/waf-detection/src/xss.rs` = blob `28f28f64b160ea2e7e40192c448eec56f29d50a4`
//!   (`xss-javascript-proto` byte-identical to the family-4 commit `803025b`,
//!   `xss-event-handler` to the family-3b commit `d2373ac`).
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

/// A9 — the four rules M2 family 8 touches, in their state on `main` before it, `15fac50`
/// (blob `86199ddf`, the same as the family-7 commit `746e49c`). Each starts a keyword with a
/// word boundary (`\bunion`, `\bor`, `\band`, and `\bfrom` after a projection literal), and
/// there is none between a digit and a letter, so the keyword is missed right after a number:
/// `1union select 1,2`, `x' and 1=0union select …`, `1 EXCEPT SELECT 1from users`,
/// `x' and 1=2or 1=1`. PostgreSQL <= 14 reads `123abc` as `123` then `abc` (PostgreSQL 15
/// release notes, E.21.2). No mutator generates these forms yet (S11, a separate PR), so
/// the fixture is checked against the family's corpus cases. Fixed by M2 family 8
/// (`fix/sec-famiglia-8`); [`table_a9`] ablates all four.
/// `sqli-union-select` (Critical, PL1), `15fac50` `sqli.rs:38` (family 7).
pub const A9_SQLI_UNION_SELECT_F7: &str = r#"(?i)\bunion(?:\s+(?:all|distinct))?(?:\s+select\b|\s*(?:\(\s*){1,4}select\b\s*(?:(?:all|distinct)\s+)?(?:[\d*@'"`(-]|null\b|[\w.$]+\s*(?:,|\(|\bfrom\b))|(?:\s+|\s*(?:\(\s*){1,4})values\s*(?:row\s*\(|\(\s*(?:(?:[-+]?(?:0x[0-9a-f]+|[0-9]+(?:\.[0-9]+)?(?:e[0-9]+)?)|(?:'[^']{0,32}'|"[^"]{0,32}")|null\b)\s*[,)]|\(\s*select\b|[0-9a-z_.$]+\(|@@\w)))|(?:['"`)]|(?:^|\x{FFFD})\s*[-+]?(?:0x[0-9a-f]+|[0-9]+(?:\.[0-9]+)?(?:e[0-9]+)?))\s*union(?:\s+(?:all|distinct))?(?:\s+|\s*(?:\(\s*){1,4})table\s+(?:[0-9a-z_$]+(?:\.[0-9a-z_$]+)?|`[^`]{1,64}`|"[^"]{1,64}")\s*(?:$|\x{FFFD}|--|#|/\*|;|\))"#;

/// `sqli-set-operator` (Critical, PL1), `15fac50` `sqli.rs:86` (family 7).
pub const A9_SQLI_SET_OPERATOR_F7: &str = r#"(?i)(?:['"`)]|(?:^|\x{FFFD})\s*[-+]?(?:0x[0-9a-f]+|[0-9]+(?:\.[0-9]+)?(?:e[0-9]+)?))\s*(?:intersect|except|minus)(?:\s+(?:all|distinct))?(?:\s+|\s*(?:\(\s*){1,4})select\b\s*(?:(?:all|distinct)\s+)?(?:\*|@@\w|\(?\s*(?:[-+]?(?:0x[0-9a-f]+|[0-9]+(?:\.[0-9]+)?(?:e[0-9]+)?)|(?:'[^']{0,32}'|"[^"]{0,32}")|null\b)\s*(?:,|\)|$|\x{FFFD}|--|#|/\*|;|\b(?:from|where|union|intersect|except|minus|order|limit|group|into|having)\b)|\(\s*select\b|[0-9a-z_.$]+(?:\(|\s+\(\s*\))|[0-9a-z_.$]+(?:\s*,\s*[0-9a-z_.$]+){0,16}\s*\bfrom\s+(?:[0-9a-z_$]+(?:\.[0-9a-z_$]+)?|`[^`]{1,64}`|"[^"]{1,64}")\s*(?:$|\x{FFFD}|--|#|/\*|;|\)|,|\b(?:where|union|intersect|except|minus|order|limit|group|having|join|into)\b))"#;

/// `sqli-tautology-or` (Critical, PL1), `15fac50` `sqli.rs:134`, byte-identical to the
/// family-6 commit `40bdf7c` (blob `8fdde248`, line 70).
pub const A9_SQLI_TAUTOLOGY_OR_F6: &str = r#"(?i)(?:\bor\s+(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)\s*=\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s+like\s+(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?))|['"`)]\s*(?:or\b|\|\|)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?)or\b|['"][\s)]{0,8}\|\||(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?\|\|)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?)or\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?\|\|)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}\|\|[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

/// `sqli-tautology-and` (Warning, PL2), `15fac50` `sqli.rs:188`, byte-identical to
/// `40bdf7c` line 124.
pub const A9_SQLI_TAUTOLOGY_AND_F6: &str = r#"(?i)(?:\band\s+(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)\s*=\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s+like\s+(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?))|['"`)]\s*(?:and\b|&&)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?)and\b|['"][\s)]{0,8}&&|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?&&)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?)and\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?)\s*)?&&)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}&&[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

/// A10 — the four rules M2 family 9 touches, in their state on `main` before it, `cf687a2`
/// (blob `c9134462`, the same as the family-8 commit `0eeefbe`). Their injection anchors take
/// a number only at the START of the value (families 6 and 7, so that dates and prices in
/// prose are not anchors), a quote, a backtick or `)`. The classic blind form, breakout +
/// a constant predicate + the operator, has none of them right before the operator, so it is
/// missed: `x' and 1=0 INTERSECT select 1,2-- -`, `x' and 1=2 or 'b'>'a'-- -`, `1 and 1=0 or
/// NOT 0`, `x' and 1=0 or(1)=(1)-- -` (FIX-8 §10, D-10). Fixed by M2 family 9
/// (`fix/sec-famiglia-9`); [`table_a10`] ablates all four.
/// `sqli-union-select` (Critical, PL1), `cf687a2` `sqli.rs:87` (its UNION TABLE branch has the
/// set operator's anchor).
pub const A10_SQLI_UNION_SELECT_F8: &str = r#"(?i)(?:\b|(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))union(?:\s+(?:all|distinct))?(?:\s+select\b|\s*(?:\(\s*){1,4}select\b\s*(?:(?:all|distinct)\s+)?(?:[\d*@'"`(-]|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|null\b|[\w.$]+\s*(?:,|\(|\bfrom\b))|(?:\s+|\s*(?:\(\s*){1,4})values\s*(?:row\s*\(|\(\s*(?:(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|(?:'[^']{0,32}'|"[^"]{0,32}")|null\b)\s*[,)]|\(\s*select\b|[0-9a-z_.$]+\(|@@\w)))|(?:['"`)]|(?:^|\x{FFFD})\s*[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))\s*union(?:\s+(?:all|distinct))?(?:\s+|\s*(?:\(\s*){1,4})table\s+(?:[0-9a-z_$]+(?:\.[0-9a-z_$]+)?|`[^`]{1,64}`|"[^"]{1,64}")\s*(?:$|\x{FFFD}|--|#|/\*|;|\))"#;

/// `sqli-set-operator` (Critical, PL1), `cf687a2` `sqli.rs:140`.
pub const A10_SQLI_SET_OPERATOR_F8: &str = r#"(?i)(?:['"`)]|(?:^|\x{FFFD})\s*[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))\s*(?:intersect|except|minus)(?:\s+(?:all|distinct))?(?:\s+|\s*(?:\(\s*){1,4})select\b\s*(?:(?:all|distinct)\s+)?(?:\*|@@\w|\(?\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|(?:'[^']{0,32}'|"[^"]{0,32}")|null\b)\s*(?:,|\)|$|\x{FFFD}|--|#|/\*|;|(?:from|where|union|intersect|except|minus|order|limit|group|into|having)\b)|\(\s*select\b|[0-9a-z_.$]+(?:\(|\s+\(\s*\))|[0-9a-z_.$]+(?:\s*,\s*[0-9a-z_.$]+){0,16}\s*\bfrom\s+(?:[0-9a-z_$]+(?:\.[0-9a-z_$]+)?|`[^`]{1,64}`|"[^"]{1,64}")\s*(?:$|\x{FFFD}|--|#|/\*|;|\)|,|\b(?:where|union|intersect|except|minus|order|limit|group|having|join|into)\b))"#;

/// `sqli-tautology-or` (Critical, PL1), `cf687a2` `sqli.rs:198`.
pub const A10_SQLI_TAUTOLOGY_OR_F8: &str = r#"(?i)(?:(?:\b|(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))or\s+(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)\s*=\s*(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s+like\s+(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))|['"`)]\s*(?:or\b|\|\|)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)or\b|['"][\s)]{0,8}\|\||(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?\|\|)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)or\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?\|\|)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}\|\|[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

/// `sqli-tautology-and` (Warning, PL2), `cf687a2` `sqli.rs:255`.
pub const A10_SQLI_TAUTOLOGY_AND_F8: &str = r#"(?i)(?:(?:\b|(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))and\s+(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)\s*=\s*(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s+like\s+(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))|['"`)]\s*(?:and\b|&&)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)and\b|['"][\s)]{0,8}&&|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?&&)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)and\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?&&)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}&&[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

/// A11 — `sqli-tautology-or` and `sqli-tautology-and` in their state on `main` before the
/// E-2 precision fix M2-P1, `677bd8b` (1.0.7, blob `ffa99c56`, the same as the family-9 commit
/// `cbefd89`). Their E-2 form (`OR` / `AND` + a comparison of two operands, keyword-only)
/// takes as its RIGHT operand a single character, or a number, without requiring the token to
/// end there: `\w` matches the first letter of a word and `sql_number!` the digits of `3kg`.
/// So benign text with a number then `or` / `and` + a comparison with a word or a quantity
/// fires it: `Total 935 or 85.14 = same price`, `2 or 3 = three`, `Weight 2 or 3 = 3kg`
/// (blocked at PL1 by the OR rule). A FALSE POSITIVE, not a bypass: A11 is the reference the
/// fix is compared with, to show that restricting the form opens no bypass (no probe the
/// restricted rules let through that A11 blocks). [`table_a11`] ablates both rules.
/// `sqli-tautology-or` (Critical, PL1), `677bd8b` `sqli.rs:266`.
pub const A11_SQLI_TAUTOLOGY_OR_F9: &str = r#"(?i)(?:(?:\b|(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))or\s+(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)\s*=\s*(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s+like\s+(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))|['"`)]\s*(?:or\b|\|\|)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:or\b|\|\|)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)or\b|['"][\s)]{0,8}\|\||(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?\|\|)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:or\b|\|\|)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)or\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?\|\|)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}\|\|[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

/// `sqli-tautology-and` (Warning, PL2), `677bd8b` `sqli.rs:325`.
pub const A11_SQLI_TAUTOLOGY_AND_F9: &str = r#"(?i)(?:(?:\b|(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))and\s+(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)\s*=\s*(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s+like\s+(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))|['"`)]\s*(?:and\b|&&)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:and\b|&&)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)and\b|['"][\s)]{0,8}&&|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?&&)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:and\b|&&)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)and\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?&&)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}&&[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

/// A12 — `sqli-tautology-or` and `sqli-tautology-and` in their state on `main` after M2-P1,
/// `3151186` (blob `6c183d87`, the same as the M2-P1 commit `93822e6`). Two shapes of the same
/// rules, used by two fixes:
/// - M2-P1 D-7 (a FALSE POSITIVE): in family 6's constant-predicate form the RIGHT operand of
///   the comparison, of BETWEEN and of IN, and the operand of NOT, is a `const_literal!` (or a
///   number) that need not end a token: `0010708 and 9661424 = 6abbbea`, `4 or 5 = 5pcs`,
///   `"Size M" or 3 = 3XL` fire the rule on the `6` / `5` / `3` that starts a word. A12 is the
///   reference the precision fix is compared with: restricting the operand opens no bypass.
/// - M2 family 10 (a BYPASS): the constant-predicate form is anchored on a quote, `)`, a number
///   at the start of the value or the end of a constant predicate, never on an identifier; and
///   the E-2 form takes only `=`, comparisons and LIKE between simple operands. So OR / `||`
///   after an identifier followed by any other constant predicate passes: `admin or 1 IS NOT
///   NULL`, `x or(0x1)=(0x1)`, `col or NOT 0`, `admin||1=1`, `name or'ab'='ab'` (B0 at PL1).
///
/// [`table_a12`] ablates both rules.
/// `sqli-tautology-or` (Critical, PL1), `3151186` `sqli.rs:308`.
pub const A12_SQLI_TAUTOLOGY_OR_P1: &str = r#"(?i)(?:(?:\b|(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))or\s+(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)\s*=\s*(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w)(?:$|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)(?:$|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s+like\s+(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)(?:$|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD}))|['"`)]\s*(?:or\b|\|\|)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:or\b|\|\|)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)or\b|['"][\s)]{0,8}\|\||(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?\|\|)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:or\b|\|\|)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)or\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?\|\|)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}\|\|[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

/// `sqli-tautology-and` (Warning, PL2), `3151186` `sqli.rs:369`.
pub const A12_SQLI_TAUTOLOGY_AND_P1: &str = r#"(?i)(?:(?:\b|(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?))and\s+(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w['"`]?)\s*=\s*(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"`]?\w)(?:$|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*(?:<=|>=|<>|!=|<|>)\s*(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)(?:$|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})|(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s+like\s+(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)(?:$|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD}))|['"`)]\s*(?:and\b|&&)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:and\b|&&)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)and\b|['"][\s)]{0,8}&&|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?&&)[\s(]{0,8}(?:not\b[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|true\b|false\b)|(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)\b|(?:not\s+)?in\s*\([\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])|(?:not\s+)?between[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)[\s)]{0,8}and[\s(]{0,8}(?:(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,32}['"]|null\b|true\b|false\b)|['"])))|(?:(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|\x{FFFD})[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like\b)[\s(]{0,8}(?:(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)|['"][^'"]{0,8}['"]|null\b|true\b|false\b)[\s)]{0,8}\s*(?:and\b|&&)|(?:['"`)]\s*|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?)and\b|(?:^|\x{FFFD})\s*(?:[-+]?(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)\s*)?&&)[\s(]{0,8}(?:true|false)\b\s*(?:$|\x{FFFD}|--|#|/\*|;|\))|['"][\s)]{0,8}&&[\s(]{0,8}(?:true|false)\b\s*(?:--|#|/\*))"#;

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

/// A13 — `xss-event-handler` and `xss-javascript-proto` (Critical, PL1) before M2
/// XSS-APPTAG, `0a4052a` `xss.rs:115` / `xss.rs:66` (blob `28f28f64`): the list branch and
/// the tag walk (family 3b), and the call / URL-attribute / start-of-value branches
/// (family 4).
/// F1 bypasses (`baseline/xss.json` before the fix, all `trigger_setup = app-tag`, XSS
/// reference run `285d6b25`):
/// - an attribute breakout with NO tag of its own: a closing quote, then an out-of-list
///   handler with a live body (X1, skeleton `TAIL on… = [print ( )]`), B0 at PL1-3;
/// - a `javascript:` value with whitespace after the colon and a parenthesised callee
///   (X2 `scheme-space-ident`, skeleton `javascript:[( alert ) ( N )]`), B0 at PL1, B1 at
///   PL2-3 (`xss-js-sink-call` alone).
///
/// Fixed by M2 XSS-APPTAG (`fix/m2-xss-app-tag`).
pub const A13_XSS_EVENT_HANDLER_F3B: &str = r#"(?i)\bon(?:error|load|click|auxclick|mouse\w+|pointer\w+|focus|blur|change|submit|key\w+|abort|drag\w+|drop|input|wheel|scroll|toggle|beforetoggle|select|reset|resize|contextmenu|animation\w+|transition\w+|play|pause|ended|canplay|copy|cut|paste)\s*=|<[a-z][^\s/>]*[\s/]+(?:[^\s/>=]+(?:\s+(?:=\s*(?:"[^"]*"[\s/]*|'[^']*'[\s/]*|[^\s>"'][^\s>]*\s+)|/[\s/]*)?|=\s*(?:"[^"]*"[\s/]*|'[^']*'[\s/]*|[^\s>"'][^\s>]*\s+)|/[\s/]*))*on[a-z]{3,}\s*=\s*(?:"[\w$\s]*[^\w$\s"\x{FFFD}]|'[\w$\s]*[^\w$\s'\x{FFFD}]|[\w$]+[^\w$\s>"'\x{FFFD}]|[^\w$\s>"'=\x{FFFD}])"#;

/// A13 (scheme half) — `xss-javascript-proto`, see [`A13_XSS_EVENT_HANDLER_F3B`].
pub const A13_XSS_JAVASCRIPT_PROTO_F4: &str = r#"(?i)javascript\s*:[^()]*[a-z_$][\w$]*\(|\b(?:href|src|action|f(?:ormaction|rom)|data|values|to|url)\s*=[\x00-\x20]*(?:["'`][\x00-\x20]*)?j[\t\n\r]*a[\t\n\r]*v[\t\n\r]*a[\t\n\r]*s[\t\n\r]*c[\t\n\r]*r[\t\n\r]*i[\t\n\r]*p[\t\n\r]*t[\t\n\r]*:|(?:^|\x{FFFD})[\x00-\x20]*j[\t\n\r]*a[\t\n\r]*v[\t\n\r]*a[\t\n\r]*s[\t\n\r]*c[\t\n\r]*r[\t\n\r]*i[\t\n\r]*p[\t\n\r]*t[\t\n\r]*:(?:[^\s\x{FFFD}]|\s+[a-z_$][\w$.]*(?:[`\[]|\s*=))"#;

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

/// `SQLI_RULES` (current) in its state before M2 family 8: `sqli-union-select`,
/// `sqli-set-operator`, `sqli-tautology-or` and `sqli-tautology-and` ablated to A9.
pub fn table_a9() -> Vec<AblatedRule> {
    let mut t = sqli_rules();
    for (id, pattern) in [
        ("sqli-union-select", A9_SQLI_UNION_SELECT_F7),
        ("sqli-set-operator", A9_SQLI_SET_OPERATOR_F7),
        ("sqli-tautology-or", A9_SQLI_TAUTOLOGY_OR_F6),
        ("sqli-tautology-and", A9_SQLI_TAUTOLOGY_AND_F6),
    ] {
        t = ablate(&t, id, pattern);
    }
    t
}

/// `SQLI_RULES` (current) in its state before M2 family 9: `sqli-union-select`,
/// `sqli-set-operator`, `sqli-tautology-or` and `sqli-tautology-and` ablated to A10.
pub fn table_a10() -> Vec<AblatedRule> {
    let mut t = sqli_rules();
    for (id, pattern) in [
        ("sqli-union-select", A10_SQLI_UNION_SELECT_F8),
        ("sqli-set-operator", A10_SQLI_SET_OPERATOR_F8),
        ("sqli-tautology-or", A10_SQLI_TAUTOLOGY_OR_F8),
        ("sqli-tautology-and", A10_SQLI_TAUTOLOGY_AND_F8),
    ] {
        t = ablate(&t, id, pattern);
    }
    t
}

/// `SQLI_RULES` (current) in its state before M2-P1: `sqli-tautology-or` and
/// `sqli-tautology-and` ablated to A11 (the E-2 form without the end-of-token requirement).
pub fn table_a11() -> Vec<AblatedRule> {
    let mut t = sqli_rules();
    for (id, pattern) in [("sqli-tautology-or", A11_SQLI_TAUTOLOGY_OR_F9), ("sqli-tautology-and", A11_SQLI_TAUTOLOGY_AND_F9)] {
        t = ablate(&t, id, pattern);
    }
    t
}

/// `SQLI_RULES` (current) with `sqli-tautology-or` and `sqli-tautology-and` ablated to A12: their
/// state after M2-P1, before the end of token after family 6's right operand (M2-P1 D-7) and
/// before family 10 (OR / `||` after an identifier).
pub fn table_a12() -> Vec<AblatedRule> {
    let mut t = sqli_rules();
    for (id, pattern) in [("sqli-tautology-or", A12_SQLI_TAUTOLOGY_OR_P1), ("sqli-tautology-and", A12_SQLI_TAUTOLOGY_AND_P1)] {
        t = ablate(&t, id, pattern);
    }
    t
}

/// `XSS_RULES` (current) with `xss-event-handler` and `xss-javascript-proto` ablated to A13:
/// their state before M2 XSS-APPTAG (no quote-anchored handler branch, no parenthesised
/// callee after `javascript:` + whitespace).
pub fn table_a13() -> Vec<AblatedRule> {
    let t = ablate(&xss_rules(), "xss-event-handler", A13_XSS_EVENT_HANDLER_F3B);
    ablate(&t, "xss-javascript-proto", A13_XSS_JAVASCRIPT_PROTO_F4)
}

/// `SQLI_RULES` (current) with `sqli-tautology-or` ablated to its pre-E-2 form.
pub fn table_pre_e2() -> Vec<AblatedRule> {
    ablate(&sqli_rules(), "sqli-tautology-or", PRE_E2_SQLI_TAUTOLOGY_OR)
}
