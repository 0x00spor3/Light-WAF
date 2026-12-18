// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Which lazy DFA scans each part of each rule ([`crate::scan`], FIX-DOS-PRODUCT).
//!
//! One table per set whose rules multiply each other's states: the content prefilter's MAIN
//! union and the `sqli`, `xss` and `rce` modules. Every other set is one group.
//!
//! A row is `(rule id, [group of each part])`, a part being a branch of the pattern's top-level
//! alternation, in source order. The tables hold the rules of every paranoia level; a lower level
//! uses the rows of its own rules.
//!
//! The rows come from a tool, and two tests hold them to the rules:
//!
//! - `tests/scan_groups.rs` fails when a rule or a part has no group, and says what to do; its
//!   ignored test `propose_groups` computes the tables below;
//! - `tests/dfa_cache_budget.rs` fails when a group clears its cache on an input generated from
//!   the rules.

use crate::scan::{BuildError, ScanSet, Table};
use crate::{Rule, LAZY_DFA_CACHE_BYTES};

/// Name of the content prefilter's MAIN union in [`TABLES`].
pub const PREFILTER_MAIN: &str = "prefilter MAIN";

/// The sets that need more than one group, by name (a module's id).
pub const TABLES: &[(&str, Table)] = &[(PREFILTER_MAIN, MAIN), ("sqli", SQLI), ("xss", XSS), ("rce", RCE)];

/// Compile a set as the datapath runs it: in the groups of its table, or in one.
pub fn compile_patterns(set: &str, rules: &[(&str, &str)]) -> Result<ScanSet, BuildError> {
    match TABLES.iter().find(|(name, _)| *name == set) {
        Some((_, table)) => ScanSet::grouped(rules, table, LAZY_DFA_CACHE_BYTES),
        None => ScanSet::single(rules.iter().map(|(_, p)| *p), LAZY_DFA_CACHE_BYTES),
    }
}

/// [`compile_patterns`] for a module's rule table.
pub fn compile(set: &str, rules: &[&Rule]) -> Result<ScanSet, BuildError> {
    let rules: Vec<(&str, &str)> = rules.iter().map(|r| (r.id, r.pattern)).collect();
    compile_patterns(set, &rules)
}

/// The content prefilter's MAIN union: 120 parts in 6 groups.
pub const MAIN: Table = &[
    ("sqli-union-select", &[3, 1]),
    ("sqli-set-operator", &[2]),
    ("sqli-tautology-or", &[3, 2, 1, 2, 3, 3]),
    ("sqli-stacked-query", &[3]),
    ("sqli-time-based", &[3]),
    ("sqli-mysql-versioned-comment", &[2]),
    ("sqli-information-schema", &[4]),
    ("sqli-json-function", &[3]),
    ("sqli-tautology-and", &[3, 3, 1, 2, 3, 3]),
    ("sqli-quote-comment", &[4]),
    ("sqli-cast-convert", &[4]),
    ("sqli-hex-literal", &[4]),
    ("sqli-error-based-fn", &[3]),
    ("sqli-error-exp-overflow", &[4]),
    ("sqli-subquery-exists", &[4]),
    ("sqli-mssql-dangerous-proc", &[2]),
    ("xss-script-tag", &[4]),
    ("xss-javascript-proto", &[3, 3, 3]),
    ("xss-event-handler", &[3, 0]),
    ("xss-dangerous-tag", &[3]),
    ("xss-eval", &[4]),
    ("xss-js-sink-call", &[4, 4]),
    ("xss-js-sink-invocation", &[3]),
    ("xss-document-cookie", &[4]),
    ("xss-vbscript-proto", &[4]),
    ("xss-data-html-uri", &[4]),
    ("xss-innerhtml", &[4]),
    ("pt-dotdot-traversal", &[5]),
    ("pt-sensitive-unix", &[4]),
    ("pt-sensitive-windows", &[4, 5, 4, 4]),
    ("pt-null-byte", &[5]),
    ("pt-unc-path", &[5]),
    ("pt-unc-admin-share", &[4]),
    ("rce-cmd-substitution", &[5]),
    ("rce-chained-command", &[3]),
    ("rce-shell-path", &[4, 4, 4]),
    ("rce-reverse-shell", &[4, 4, 4, 4]),
    ("rce-shellshock", &[4]),
    ("rce-yaml-deserialization", &[4]),
    ("rce-backtick", &[5]),
    ("rce-ifs-evasion", &[4]),
    ("rce-download-exec", &[3]),
    ("rce-windows-shell", &[4, 4, 4]),
    ("rce-logical-operator", &[5, 5]),
    ("rce-expression-language", &[1]),
    ("rce-vbscript-on-error", &[4]),
    ("rce-asp-server-intrinsic", &[3]),
    ("rce-vbscript-createobject", &[4]),
    ("rce-asp-response-write", &[4]),
    ("lfi-stream-wrapper", &[4]),
    ("lfi-filter-chain", &[3]),
    ("lfi-data-base64", &[5]),
    ("rfi-remote-script", &[3]),
    ("rfi-remote-url", &[4]),
    ("ssrf-cloud-metadata", &[4, 4, 5, 4]),
    ("ssrf-dangerous-scheme", &[4]),
    ("ssrf-loopback", &[4, 4, 4]),
    ("ssrf-ip-obfuscation", &[4, 4, 4]),
    ("ssrf-private-ip", &[3]),
    ("ldap-logical-filter", &[5]),
    ("ldap-extensible-match", &[4]),
    ("nosql-where-js", &[4]),
    ("nosql-shell-method", &[3]),
    ("nosql-js-timing", &[4]),
    ("nosql-operator", &[4]),
    ("mail-command-injection", &[3]),
    ("ssti-template-arithmetic", &[4]),
    ("ssti-erb-jsp-arithmetic", &[4]),
    ("ssti-python-dunder", &[1]),
    ("ssti-jinja-object", &[1]),
    ("ssti-template-statement", &[1]),
    ("ssti-smarty-php", &[5]),
    ("ssti-freemarker-directive", &[4, 5, 4]),
    ("scanner-tool-ua", &[3, 5]),
    ("scanner-oob-interaction", &[3]),
    ("ssi-directive", &[3]),
    ("xxe-entity-declaration", &[4]),
    ("xxe-doctype-external", &[4]),
    ("xxe-utf7-encoding", &[4]),
    ("xxe-xs-include-namespace", &[4]),
    ("xxe-schemalocation-single-url", &[1]),
    ("hdr-crlf-header-injection", &[1]),
    ("hdr-crlf-control-char", &[2]),
    ("hdr-crlf-in-body", &[5]),
];

/// The `sqli` module: 27 parts in 3 groups.
pub const SQLI: Table = &[
    ("sqli-union-select", &[2, 0]),
    ("sqli-set-operator", &[1]),
    ("sqli-tautology-or", &[2, 1, 0, 1, 0, 2]),
    ("sqli-stacked-query", &[2]),
    ("sqli-time-based", &[2]),
    ("sqli-mysql-versioned-comment", &[1]),
    ("sqli-information-schema", &[2]),
    ("sqli-json-function", &[2]),
    ("sqli-tautology-and", &[2, 2, 0, 1, 2, 2]),
    ("sqli-quote-comment", &[0]),
    ("sqli-cast-convert", &[0]),
    ("sqli-hex-literal", &[0]),
    ("sqli-error-based-fn", &[0]),
    ("sqli-error-exp-overflow", &[0]),
    ("sqli-subquery-exists", &[0]),
    ("sqli-mssql-dangerous-proc", &[1]),
];

/// The `xss` module: 15 parts in 2 groups.
pub const XSS: Table = &[
    ("xss-script-tag", &[1]),
    ("xss-javascript-proto", &[1, 1, 1]),
    ("xss-event-handler", &[1, 0]),
    ("xss-dangerous-tag", &[1]),
    ("xss-eval", &[1]),
    ("xss-js-sink-call", &[1, 1]),
    ("xss-js-sink-invocation", &[1]),
    ("xss-document-cookie", &[1]),
    ("xss-vbscript-proto", &[1]),
    ("xss-data-html-uri", &[1]),
    ("xss-innerhtml", &[1]),
];

/// The `rce` module: 24 parts in 2 groups.
pub const RCE: Table = &[
    ("rce-cmd-substitution", &[0]),
    ("rce-chained-command", &[0]),
    ("rce-shell-path", &[0, 0, 0]),
    ("rce-reverse-shell", &[0, 0, 0, 0]),
    ("rce-shellshock", &[0]),
    ("rce-yaml-deserialization", &[0]),
    ("rce-backtick", &[1]),
    ("rce-ifs-evasion", &[0]),
    ("rce-download-exec", &[0]),
    ("rce-windows-shell", &[0, 0, 0]),
    ("rce-logical-operator", &[0, 0]),
    ("rce-expression-language", &[0]),
    ("rce-vbscript-on-error", &[0]),
    ("rce-asp-server-intrinsic", &[0]),
    ("rce-vbscript-createobject", &[0]),
    ("rce-asp-response-write", &[0]),
];
