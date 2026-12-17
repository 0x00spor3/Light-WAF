// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `AblatedOracle` (plan §2.2): the REAL request construction, connection phase and
//! normalization (`waf_corpus::Harness::prepare`), then an emulation of a native content
//! module (`sqli` or `xss`) over a SUPPLIED rule table — so the search engine can be
//! shown to rediscover known bypasses on a WAF that is vulnerable to them (the rule as it
//! was before its fix, see `tests/fixtures/ablated_rules.rs`).
//!
//! The emulation reads the same surfaces as the module's `inspect` (path, query, cookie,
//! body, the derived decoded channel and the inspectable headers — the two content
//! modules read the identical set) and toggles the one derived piece the ablation needs:
//! for `sqli`, the SQL comment collapse ([`CommentCollapse`]: block comments, and since M2
//! famiglia 5 line comments followed by a line break, [`collapse_sql_comments`]); for `xss`, the
//! HTML-entity-decoded variants of the derived channel (plan §2.2, decision 2026-12-01).
//! The surface helpers are `pub(crate)` in `waf-detection`, so they are REPLICATED here
//! (datapath visibility unchanged), each citing its origin:
//! `main` @ 7d07e62, `crates/waf-detection/src/sqli.rs` blob c2c86c46 (the line-comment
//! collapse: blob 4cb358ea, `fix/sec-famiglia-5`),
//! `crates/waf-detection/src/lib.rs` blob 1ef20799; the `xss` table is
//! `waf_detection::xss::XSS_RULES` (`crates/waf-detection/src/xss.rs` blob badad739 @
//! `main` 1a4dd69). The fidelity tests (`tests/ablated.rs`) pin the replicas: with
//! `table = SQLI_RULES` + collapse on, and `table = XSS_RULES` + entity channel on, the
//! emulation must fire exactly the rules the real module fires, on every corpus case of
//! that module, PL1-3.

use std::collections::HashSet;

use regex::RegexSet;
use waf_core::{ParsedBody, RequestContext, ScoreContribution, Severity};
use waf_corpus::{CaseOutcome, FieldRef, Harness, Prepared, Verdict};
use waf_detection::sqli::SQLI_RULES;
use waf_detection::xss::XSS_RULES;
use waf_normalizer::body::multipart_field_text;
use waf_normalizer::url::{base64_derived, canonicalize_multipart_field, html_entity_decode_evasion};

use crate::oracle::{oracle_regex_set, Eval, Oracle, SEVERITY, THRESHOLD};
use crate::probe::Probe;

/// Module id the emulated SQLi contributions are attributed to (as the real module's).
pub const MODULE: &str = "sqli";
/// Module id the emulated XSS contributions are attributed to.
pub const MODULE_XSS: &str = "xss";

/// One rule of a supplied table: same shape as `waf_detection::Rule`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AblatedRule {
    pub id: &'static str,
    pub pattern: &'static str,
    pub severity: Severity,
    /// Minimum paranoia level at which the rule is active.
    pub paranoia: u8,
}

/// A comment-collapse transform: `Some(collapsed)` when the value changed.
pub type CommentCollapse = fn(&str) -> Option<String>;

/// The CURRENT native XSS table (`waf_detection::xss::XSS_RULES`), as ablatable rules.
pub fn xss_rules() -> Vec<AblatedRule> {
    XSS_RULES
        .iter()
        .map(|r| AblatedRule { id: r.id, pattern: r.pattern, severity: r.severity, paranoia: r.paranoia })
        .collect()
}

/// The CURRENT native table (`waf_detection::sqli::SQLI_RULES`), as ablatable rules.
pub fn sqli_rules() -> Vec<AblatedRule> {
    SQLI_RULES
        .iter()
        .map(|r| AblatedRule { id: r.id, pattern: r.pattern, severity: r.severity, paranoia: r.paranoia })
        .collect()
}

/// `table` with the pattern of rule `id` replaced by `pattern` (severity, PL and order
/// unchanged).
///
/// # Panics
/// When `id` is not in `table` — an ablation of a non-existent rule is a test bug.
pub fn ablate(table: &[AblatedRule], id: &str, pattern: &'static str) -> Vec<AblatedRule> {
    assert!(table.iter().any(|r| r.id == id), "ablate: rule {id:?} is not in the table");
    table
        .iter()
        .map(|r| if r.id == id { AblatedRule { pattern, ..*r } } else { *r })
        .collect()
}

/// REPLICA of `waf_detection::sqli::collapse_sql_block_comments` (`pub(crate)`, unchanged by M2 famiglia 5,
/// `sqli.rs:189-215` @ 7d07e62, blob c2c86c46): each CLOSED `/* … */` becomes one space.
/// Byte-identical to the pre-fix fixture A5 (`b282f37`, `sqli.rs:175-201`).
pub fn collapse_sql_block_comments(s: &str) -> Option<String> {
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

/// REPLICA of `waf_detection::sqli::collapse_sql_line_comments` (`pub(crate)`, M2 famiglia 5,
/// `sqli.rs:246-301` on branch `fix/sec-famiglia-5`, blob 4cb358ea): each `#…` / `--…` line
/// comment FOLLOWED by a line break (LF, CR, CRLF, or the multipart fallback's framing
/// marker U+FFFE, FIX-CANON R1) becomes one space; a trailing comment is left verbatim.
/// Copied verbatim (doc aside); the fidelity test pins it.
pub fn collapse_sql_line_comments(s: &str) -> Option<String> {
    use waf_normalizer::marker::{FALLBACK_MARKER, FALLBACK_MARKER_UTF8};
    /// The next position of one line-end kind at or after a position; `usize::MAX` = none.
    struct Next {
        find: fn(&str) -> Option<usize>,
        at: Option<usize>,
    }
    impl Next {
        fn from(&mut self, s: &str, i: usize) -> usize {
            match self.at {
                Some(p) if p >= i => p,
                _ => {
                    let p = (self.find)(&s[i..]).map_or(usize::MAX, |r| i + r);
                    self.at = Some(p);
                    p
                }
            }
        }
    }
    let next = |find: fn(&str) -> Option<usize>| Next { find, at: None };
    let (mut lf, mut cr, mut marker) = (next(|h| h.find('\n')), next(|h| h.find('\r')), next(|h| h.find(FALLBACK_MARKER)));
    let b = s.as_bytes();
    let mut out: Option<String> = None;
    let (mut i, mut last) = (0, 0);
    while i < b.len() {
        let c = b[i];
        if c != b'#' && !(c == b'-' && b.get(i + 1) == Some(&b'-')) {
            i += 1;
            continue;
        }
        // `#` and `-` are ASCII, so `i` is a char boundary; so is every line end below.
        // A short line (the dense case) is crossed inline; a longer one, or a missing line
        // end, falls back to the cached memchr searches.
        let near = b[i + 1..].iter().take(64).position(|&c| matches!(c, b'\n' | b'\r' | 0xEF)).map(|r| i + 1 + r);
        let eol = match near {
            Some(j) if b[j] != 0xEF || b[j..].starts_with(FALLBACK_MARKER_UTF8) => j,
            _ => lf.from(s, i).min(cr.from(s, i)).min(marker.from(s, i)),
        };
        if eol == usize::MAX {
            break; // no line break after this comment: it runs to the end, left verbatim
        }
        let end = match b[eol] {
            b'\r' if b.get(eol + 1) == Some(&b'\n') => eol + 2,
            b'\n' | b'\r' => eol + 1,
            _ => eol + FALLBACK_MARKER.len_utf8(),
        };
        let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
        o.push_str(&s[last..i]);
        o.push(' '); // the comment and its line break become one token separator
        last = end;
        i = end;
    }
    out.map(|mut o| {
        o.push_str(&s[last..]);
        o
    })
}

/// REPLICA of `waf_detection::sqli::collapse_sql_comments` (`sqli.rs:307-311`, same blob): the
/// CURRENT collapse of the sqli module and of the prefilter — block comments, then line
/// comments. Use it as the faithful collapse; [`collapse_sql_block_comments`] alone is the
/// pre-famiglia-5 behaviour (fixture A5).
pub fn collapse_sql_comments(s: &str) -> Option<String> {
    let block = collapse_sql_block_comments(s);
    let line = collapse_sql_line_comments(block.as_deref().unwrap_or(s));
    line.or(block)
}

/// How the derived (decoded) channel is handled, and which module the contributions are
/// attributed to.
#[derive(Debug, Clone, Copy)]
enum Mode {
    /// `sqli`: scan the real derived channel, and — when `Some` — the block-comment
    /// collapsed copy of each surface value alongside it (the pre-G-1 behaviour is
    /// `None`).
    Sqli(Option<CommentCollapse>),
    /// `xss`: scan the real derived channel, INCLUDING (`true`) or EXCLUDING (`false`)
    /// its HTML-entity-decoded variants. `false` emulates a WAF without the entity
    /// evasion channel — the pre-entity behaviour X5 is shown to bypass.
    Xss { entity: bool },
}

/// Real request construction + connection phase + normalization (one corpus [`Harness`]
/// for the PL, reused), then a content-module emulation over a table.
pub struct AblatedOracle {
    pl: u8,
    /// Module id the contributions are attributed to (`"sqli"` / `"xss"`).
    module: &'static str,
    /// Rules active at `pl`, index-aligned with `set`.
    rules: Vec<AblatedRule>,
    set: RegexSet,
    mode: Mode,
    /// Used ONLY for [`Harness::prepare`]; its content modules never run here.
    harness: Harness,
}

impl AblatedOracle {
    /// A `sqli` emulation over `table` active at `pl` (`paranoia <= pl`, as
    /// `SqliModule::init`). `collapse = None` disables the block-comment collapse (the
    /// pre-G-1 behaviour).
    ///
    /// # Panics
    /// When `pl` is not 1..=3.
    pub fn new(pl: u8, table: &[AblatedRule], collapse: Option<CommentCollapse>) -> Result<Self, regex::Error> {
        Self::build(pl, MODULE, table, Mode::Sqli(collapse))
    }

    /// An `xss` emulation over `table` active at `pl` (as `XssModule::init`). `entity`
    /// includes (`true`) or excludes (`false`) the HTML-entity-decoded variants of the
    /// derived channel.
    ///
    /// # Panics
    /// When `pl` is not 1..=3.
    pub fn new_xss(pl: u8, table: &[AblatedRule], entity: bool) -> Result<Self, regex::Error> {
        Self::build(pl, MODULE_XSS, table, Mode::Xss { entity })
    }

    fn build(pl: u8, module: &'static str, table: &[AblatedRule], mode: Mode) -> Result<Self, regex::Error> {
        assert!((1..=3).contains(&pl), "paranoia level must be 1..=3, got {pl}");
        let rules: Vec<AblatedRule> = table.iter().filter(|r| r.paranoia <= pl).copied().collect();
        let set = oracle_regex_set(rules.iter().map(|r| r.pattern))?; // budget: `ORACLE_DFA_CACHE_BYTES`
        Ok(Self { pl, module, rules, set, mode, harness: Harness::new(pl, SEVERITY) })
    }

    pub fn pl(&self) -> u8 {
        self.pl
    }

    /// Evaluate a corpus-shaped field. There is no prefilter here: the fast fields of
    /// the [`Eval`] mirror the full ones (and `prefilter` is always empty). A request
    /// that never reaches inspection gets the outcome the real pipeline reports — a
    /// connection-phase reject (verdict Reject/Block, its rule id) or a normalization
    /// failure (Block, `normalization-error`, `normalization_failed`) — exactly as in
    /// [`PipelineOracle`](crate::PipelineOracle).
    pub fn eval_field(&self, field: FieldRef<'_>) -> Eval {
        let outcome = self.outcome(field);
        Eval::from_outcomes(outcome.clone(), &outcome, THRESHOLD)
    }

    fn outcome(&self, field: FieldRef<'_>) -> CaseOutcome {
        let ctx = match self.harness.prepare(field) {
            Prepared::Ready(ctx) => ctx,
            Prepared::Rejected(outcome) | Prepared::NormalizationFailed(outcome) => return outcome,
        };

        let contributions: Vec<ScoreContribution> = self
            .matches(&ctx)
            .into_iter()
            .map(|idx| {
                let rule = &self.rules[idx];
                ScoreContribution {
                    module: self.module.to_string(),
                    rule_id: rule.id.to_string(),
                    severity: Some(rule.severity),
                    points: SEVERITY.points_for(rule.severity),
                }
            })
            .collect();
        CaseOutcome {
            triggered: !contributions.is_empty(),
            score: contributions.iter().map(|c| c.points).sum(),
            matched_rules: contributions.iter().map(|c| c.rule_id.clone()).collect(),
            contributions,
            verdict: Verdict::Allow,
            normalization_failed: false,
            fastpath_skipped: false,
        }
    }

    /// The surfaces of the module's `inspect`: path, query values, cookie values, body
    /// values, the derived (decoded) channel and the inspectable headers. For `sqli`,
    /// when the collapse is on, the collapsed copy of each value is scanned ALONGSIDE the
    /// originals; for `xss` with the entity switch off, the entity-decoded variants are
    /// dropped FROM the derived channel. Returns the indices of the rules that match at
    /// least one value, deduplicated and sorted (`all_matches`).
    fn matches(&self, ctx: &RequestContext) -> Vec<usize> {
        let body_vals = body_str_values(&ctx.normalized.body);
        match self.mode {
            Mode::Sqli(collapse) => {
                let collapsed: Vec<String> = match collapse {
                    Some(collapse) => sqli_surfaces(ctx, &body_vals).filter_map(collapse).collect(),
                    None => Vec::new(),
                };
                all_matches(&self.set, sqli_surfaces(ctx, &body_vals).chain(collapsed.iter().map(String::as_str)))
            }
            Mode::Xss { entity } => {
                let derived = xss_derived(ctx, &body_vals, entity);
                all_matches(&self.set, base_surfaces(ctx, &body_vals).chain(derived.iter().map(String::as_str)))
            }
        }
    }
}

impl Oracle for AblatedOracle {
    fn eval(&self, p: &Probe) -> Eval {
        p.with_field(|field| self.eval_field(field))
    }

    /// Every contribution here is an emulated `sqli` rule: the number of (inspected
    /// value, rule) pairs over the emulated surfaces (collapsed copies included when the
    /// collapse is on). 0 when the request never reaches inspection.
    fn match_multiplicity(&self, p: &Probe, _eval: &Eval) -> u32 {
        p.with_field(|field| match self.harness.prepare(field) {
            Prepared::Ready(ctx) => match self.mode {
                Mode::Sqli(collapse) => match_pairs(&self.set, &ctx, collapse),
                Mode::Xss { entity } => {
                    let body_vals = body_str_values(&ctx.normalized.body);
                    let derived = xss_derived(&ctx, &body_vals, entity);
                    let pairs: usize = base_surfaces(&ctx, &body_vals)
                        .chain(derived.iter().map(String::as_str))
                        .map(|v| self.set.matches(v).len())
                        .sum();
                    u32::try_from(pairs).unwrap_or(u32::MAX)
                }
            },
            Prepared::Rejected(_) | Prepared::NormalizationFailed(_) => 0,
        })
    }
}

/// The module's inspected surfaces WITHOUT the derived channel: path, query, cookie, body
/// values and the inspectable headers. The derived channel is added separately so the XSS
/// entity switch can filter it.
fn base_surfaces<'a>(ctx: &'a RequestContext, body_vals: &'a [String]) -> impl Iterator<Item = &'a str> {
    let n = &ctx.normalized;
    std::iter::once(n.path.as_str())
        .chain(n.query_params.iter().map(|(_, v)| v.as_str()))
        .chain(n.cookies.iter().map(|(_, v)| v.as_str()))
        .chain(body_vals.iter().map(String::as_str))
        .chain(inspectable_header_values(ctx))
}

/// The derived channel the XSS emulation scans. With `entity` on it is the real
/// `derived_decoded` (so the emulation is faithful to the module). With `entity` off, the
/// HTML-entity-decoded variants are removed: a variant is dropped when it equals
/// `html_entity_decode_evasion` of some base surface value or of one of its base64
/// decodings (the only two ways the normalizer feeds an entity-decoded string into the
/// derived channel, `waf-normalizer url::derive_variants`). This emulates a WAF without
/// the §6-D1 entity evasion channel (plan §2.2); any coincidental non-entity derived
/// value equal to one of those is negligible for the sanity oracle.
fn xss_derived(ctx: &RequestContext, body_vals: &[String], entity: bool) -> Vec<String> {
    let derived = &ctx.normalized.derived_decoded;
    if entity {
        return derived.clone();
    }
    let mut entity_strings: HashSet<String> = HashSet::new();
    for v in base_surfaces(ctx, body_vals) {
        if let Some(e) = html_entity_decode_evasion(v) {
            entity_strings.insert(e);
        }
        for d in base64_derived(v) {
            if let Some(e) = html_entity_decode_evasion(&d) {
                entity_strings.insert(e);
            }
        }
    }
    derived.iter().filter(|d| !entity_strings.contains(*d)).cloned().collect()
}

/// The values the `sqli` module inspects, in its order: path, query values, cookie
/// values, body values (`body_vals` = [`body_str_values`] of the body), the derived
/// (decoded) channel and the inspectable headers (`SqliModule::inspect`,
/// `sqli.rs:250-314` @ 7d07e62). Shared by the emulation and by the match-multiplicity
/// diagnostic of both oracles, so the two never read different surfaces.
fn sqli_surfaces<'a>(ctx: &'a RequestContext, body_vals: &'a [String]) -> impl Iterator<Item = &'a str> {
    let n = &ctx.normalized;
    std::iter::once(n.path.as_str())
        .chain(n.query_params.iter().map(|(_, v)| v.as_str()))
        .chain(n.cookies.iter().map(|(_, v)| v.as_str()))
        .chain(body_vals.iter().map(String::as_str))
        .chain(n.derived_decoded.iter().map(String::as_str))
        .chain(inspectable_header_values(ctx))
}

/// Number of (inspected value, rule of `set`) pairs that match, over the `sqli`
/// surfaces plus — when `collapse` is on — the collapsed copy of each value it changes
/// (exactly the values the emulation scans). The fitness's match multiplicity (plan
/// §2.4, key 4): diagnostic only, never a verdict.
pub(crate) fn match_pairs(set: &RegexSet, ctx: &RequestContext, collapse: Option<CommentCollapse>) -> u32 {
    let body_vals = body_str_values(&ctx.normalized.body);
    let mut pairs = 0usize;
    for v in sqli_surfaces(ctx, &body_vals) {
        pairs += set.matches(v).len();
        if let Some(collapsed) = collapse.and_then(|c| c(v)) {
            pairs += set.matches(&collapsed).len();
        }
    }
    u32::try_from(pairs).unwrap_or(u32::MAX)
}

/// REPLICA of `waf_detection::all_matches` (`pub(crate)`, `lib.rs:56-71` @ 7d07e62):
/// indices of every pattern matching at least one value, deduplicated and sorted.
fn all_matches<'v>(set: &RegexSet, values: impl Iterator<Item = &'v str>) -> Vec<usize> {
    let mut matched = vec![false; set.len()];
    for v in values {
        for idx in set.matches(v).into_iter() {
            matched[idx] = true;
        }
    }
    matched.iter().enumerate().filter_map(|(i, &hit)| hit.then_some(i)).collect()
}

/// REPLICA of `waf_detection::inspectable_header_values` (`pub(crate)`, `lib.rs:240-246`
/// @ 7d07e62), over the public allowlist `waf_normalizer::header_content_inspectable`.
fn inspectable_header_values(ctx: &RequestContext) -> impl Iterator<Item = &str> {
    ctx.normalized
        .headers
        .iter()
        .filter(|(name, _)| waf_normalizer::header_content_inspectable(name))
        .map(|(_, v)| v.as_str())
}

/// REPLICA of `waf_detection::body_str_values` (`pub(crate)`, `lib.rs:249-294` @ 7d07e62),
/// over the public `waf_normalizer` multipart canonicalizers.
fn body_str_values(body: &ParsedBody) -> Vec<String> {
    match body {
        ParsedBody::FormUrlEncoded(params) => params.iter().map(|(_, v)| v.clone()).collect(),
        ParsedBody::JsonFlattened(pairs) => pairs.iter().map(|(_, v)| v.clone()).collect(),
        ParsedBody::Multipart(fields) => {
            let mut out = Vec::with_capacity(fields.len() * 2);
            for f in fields {
                out.push(canonicalize_multipart_field(&f.name));
                if let Some(filename) = &f.filename {
                    out.push(canonicalize_multipart_field(filename));
                }
                if let Some(s) = multipart_field_text(f) {
                    out.push(canonicalize_multipart_field(&s));
                }
            }
            out
        }
        // Text-only: a NUL byte marks a binary body (e.g. gRPC framing), whose content
        // is covered by the derived channel instead.
        ParsedBody::Raw(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) if !bytes.contains(&0) => vec![s.to_owned()],
            _ => vec![],
        },
        ParsedBody::None => vec![],
    }
}
