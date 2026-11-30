// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `AblatedOracle` (plan §2.2): the REAL request construction, connection phase and
//! normalization (`waf_corpus::Harness::prepare`), then an emulation of the native `sqli`
//! module over a SUPPLIED rule table — so the search engine can be shown to rediscover known bypasses on a WAF that is vulnerable to them
//! (the rule as it was before its fix, see `tests/fixtures/ablated_rules.rs`).
//!
//! The emulation reads the same surfaces as `SqliModule::inspect` and optionally applies
//! the same block-comment collapse. Those pieces are `pub(crate)` in `waf-detection`, so
//! they are REPLICATED here (datapath visibility unchanged), each citing its origin:
//! `main` @ 7d07e62, `crates/waf-detection/src/sqli.rs` blob c2c86c46,
//! `crates/waf-detection/src/lib.rs` blob 1ef20799. The fidelity test (`tests/ablated.rs`)
//! pins the replica: with table = `SQLI_RULES` and the collapse on, the emulation must
//! fire exactly the rules the real `sqli` module fires, on every SQLi corpus case, PL1-3.
//!
//! Scope of PR-2: SQLi only (the XSS emulation arrives with PR-6).

use regex::RegexSet;
use waf_core::{ParsedBody, RequestContext, ScoreContribution, Severity};
use waf_corpus::{CaseOutcome, FieldRef, Harness, Prepared, Verdict};
use waf_detection::sqli::SQLI_RULES;
use waf_normalizer::body::multipart_field_text;
use waf_normalizer::url::canonicalize_multipart_field;

use crate::oracle::{Eval, Oracle, SEVERITY, THRESHOLD};
use crate::probe::Probe;

/// Module id the emulated contributions are attributed to (as the real module's).
pub const MODULE: &str = "sqli";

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

/// REPLICA of `waf_detection::sqli::collapse_sql_block_comments` (`pub(crate)`,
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

/// Real request construction + connection phase + normalization (one corpus [`Harness`]
/// for the PL, reused), then the `sqli` emulation over a table.
pub struct AblatedOracle {
    pl: u8,
    /// Rules active at `pl`, index-aligned with `set`.
    rules: Vec<AblatedRule>,
    set: RegexSet,
    collapse: Option<CommentCollapse>,
    /// Used ONLY for [`Harness::prepare`]; its content modules never run here.
    harness: Harness,
}

impl AblatedOracle {
    /// Compile the rules of `table` active at `pl` (`paranoia <= pl`, as `SqliModule::init`).
    /// `collapse = None` disables the block-comment collapse (the pre-G-1 behaviour).
    ///
    /// # Panics
    /// When `pl` is not 1..=3.
    pub fn new(pl: u8, table: &[AblatedRule], collapse: Option<CommentCollapse>) -> Result<Self, regex::Error> {
        assert!((1..=3).contains(&pl), "paranoia level must be 1..=3, got {pl}");
        let rules: Vec<AblatedRule> = table.iter().filter(|r| r.paranoia <= pl).copied().collect();
        let set = RegexSet::new(rules.iter().map(|r| r.pattern))?;
        Ok(Self { pl, rules, set, collapse, harness: Harness::new(pl, SEVERITY) })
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
                    module: MODULE.to_string(),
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

    /// The surfaces of `SqliModule::inspect` (`sqli.rs:250-314` @ 7d07e62): path, query
    /// values, cookie values, body values, the derived (decoded) channel and the
    /// inspectable headers — plus, when the collapse is on, the collapsed copy of each
    /// (scanned ALONGSIDE the originals, never instead). Returns the indices of the rules
    /// that match at least one value, deduplicated and sorted (`all_matches`).
    fn matches(&self, ctx: &RequestContext) -> Vec<usize> {
        let body_vals = body_str_values(&ctx.normalized.body);
        let collapsed: Vec<String> = match self.collapse {
            Some(collapse) => sqli_surfaces(ctx, &body_vals).filter_map(collapse).collect(),
            None => Vec::new(),
        };
        all_matches(&self.set, sqli_surfaces(ctx, &body_vals).chain(collapsed.iter().map(String::as_str)))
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
            Prepared::Ready(ctx) => match_pairs(&self.set, &ctx, self.collapse),
            Prepared::Rejected(_) | Prepared::NormalizationFailed(_) => 0,
        })
    }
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
