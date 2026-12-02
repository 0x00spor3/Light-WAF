// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The human report, `report.md` (plan §2.7). Since PR-5a the bypass list shows each
//! hit's minimized payload and fingerprint, and a section counts the DISTINCT bypasses by
//! fingerprint ([`crate::finding`]); the robustness definition is unchanged.
//!
//! Robustness is computed ONLY over seeds the WAF blocks before any mutation: a seed
//! that is not blocked at step zero is not a bypass found by the engine and is listed in
//! its own section. Two views (plan §2.4): the SCORE view counts every in-scope B0 / B1
//! as a bypass (the WAF's real decision); the MODULE view counts only what the target
//! module did not see (B0, B1-incidental).
//!
//! The output is a pure function of the [`Run`] (no time, no path, ordered maps), so two
//! runs with the same master seed give byte-identical reports.
//!
//! PR-6b: generic over the grammar ([`Target`]). For a grammar whose findings carry a
//! trigger (XSS, [`Target::HAS_TRIGGER`]) the bypass lines and the distinct-bypass table
//! add the minimized payload's interaction and trigger setup, with their distribution;
//! for SQLi the report is unchanged.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::finding::{self, Finding};
use crate::oracle::THRESHOLD;
use crate::outcome_class::Class;
use crate::prepare::{ContextSource, Prepared, ZeroReason};
use crate::probe::Channel;
use crate::search::{Hit, Run, SeedRun};
use crate::target::Target;

/// Short channel family for the report's channel dimension.
pub fn channel_kind(c: &Channel) -> &'static str {
    match c {
        Channel::Query { .. } => "query",
        Channel::RawQuery => "raw-query",
        Channel::Form { .. } => "form",
        Channel::FormRaw => "form-raw",
        Channel::Json { .. } => "json",
        Channel::JsonRaw => "json-raw",
        Channel::RawBody { .. } => "raw-body",
        Channel::Post { .. } => "post",
        Channel::Get { .. } => "get",
        Channel::Grpc => "grpc",
        Channel::Multipart { .. } => "multipart",
        Channel::Cookie { .. } => "cookie",
        Channel::CookieRaw => "cookie-raw",
        Channel::Header { .. } => "header",
        Channel::Path => "path",
    }
}

/// A string as an inline code span (Rust-escaped, so control characters are visible).
fn code(s: &str) -> String {
    let escaped = format!("{s:?}");
    if escaped.contains('`') {
        format!("`` {escaped} ``")
    } else {
        format!("`{escaped}`")
    }
}

/// [`code`] for a table cell (`|` would split the cell).
fn cell_code(s: &str) -> String {
    code(s).replace('|', "\\|")
}

fn rules_cell(rules: &[String]) -> String {
    if rules.is_empty() {
        "-".to_string()
    } else {
        rules.join(", ")
    }
}

fn chain_label(hit: &Hit) -> String {
    hit.chain.iter().map(|s| format!("{}:{}", s.mutator, s.form)).collect::<Vec<_>>().join(" → ")
}

fn backends_label(hit: &Hit) -> String {
    hit.backends().iter().map(|b| b.to_string()).collect::<Vec<_>>().join("+")
}

fn ratio(bypassed: usize, blocked: usize) -> String {
    if blocked == 0 {
        "n/a".to_string()
    } else {
        format!("{:.3}", 1.0 - bypassed as f64 / blocked as f64)
    }
}

fn median(mut v: Vec<usize>) -> String {
    if v.is_empty() {
        return "-".to_string();
    }
    v.sort_unstable();
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2].to_string()
    } else {
        let m = (v[n / 2 - 1] + v[n / 2]) as f64 / 2.0;
        format!("{m:.1}")
    }
}

/// The best class a blocked seed reached (B0 < B1-incidental < B1), `None` = held.
fn best_class<L: Target>(r: &SeedRun<L>) -> Option<Class> {
    if r.first_b0.is_some() {
        Some(Class::B0)
    } else if r.first_module_blind.is_some() {
        Some(Class::B1Incidental)
    } else {
        r.first_b1.as_ref().map(|h| h.outcome.class)
    }
}

#[derive(Default)]
struct Group {
    seeds: usize,
    blocked: usize,
    evaluations: u64,
    b0: usize,
    b1_incidental: usize,
    b1: usize,
    module_blind: usize,
    prefilter: usize,
    depths: Vec<usize>,
    /// mutator id → number of first-bypass chains it appears in.
    mutators: BTreeMap<&'static str, usize>,
}

impl Group {
    fn add<L: Target>(&mut self, r: &SeedRun<L>) {
        // A seed excluded by the transport guard is not part of the robustness (listed in
        // its own section).
        if r.prepared.excluded() {
            return;
        }
        self.seeds += 1;
        self.prefilter += r.prefilter.len();
        if !r.blocked_at_origin() {
            return;
        }
        self.blocked += 1;
        self.evaluations += r.evaluations;
        match best_class(r) {
            Some(Class::B0) => self.b0 += 1,
            Some(Class::B1Incidental) => self.b1_incidental += 1,
            Some(Class::B1) => self.b1 += 1,
            Some(Class::Blocked) | None => {}
        }
        if r.first_module_blind.is_some() {
            self.module_blind += 1;
        }
        if let Some(hit) = r.first_bypass() {
            self.depths.push(hit.chain.len());
            let mut ids: Vec<&'static str> = hit.chain.iter().map(|s| s.mutator).collect();
            ids.sort_unstable();
            ids.dedup();
            for id in ids {
                *self.mutators.entry(id).or_default() += 1;
            }
        }
    }

    fn bypassed(&self) -> usize {
        self.b0 + self.b1_incidental + self.b1
    }

    fn top_mutators(&self) -> String {
        let mut v: Vec<(&&'static str, &usize)> = self.mutators.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        if v.is_empty() {
            return "-".to_string();
        }
        v.iter().take(3).map(|(id, n)| format!("{id} ({n})")).collect::<Vec<_>>().join(", ")
    }

    fn row(&self, s: &mut String, module: &str, pl: &str, channel: &str) {
        let _ = writeln!(
            s,
            "| {module} | {pl} | {channel} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            self.seeds,
            self.blocked,
            self.evaluations,
            self.b0,
            self.b1_incidental,
            self.b1,
            self.prefilter,
            ratio(self.bypassed(), self.blocked),
            ratio(self.module_blind, self.blocked),
            median(self.depths.clone()),
            self.top_mutators(),
        );
    }
}

/// Render `report.md` for `run`; `oracle` names the oracle it ran on.
pub fn render<L: Target>(run: &Run<L>, oracle: &str) -> String {
    let mut s = String::new();
    let cfg = &run.config;
    let _ = writeln!(s, "# waf-adversarial report — `{}`\n", run.module);
    let _ = writeln!(s, "| parameter | value |\n|---|---|");
    let _ = writeln!(s, "| oracle | {oracle} |");
    let _ = writeln!(s, "| scoring | C2 weights, block threshold T = {THRESHOLD} (full path) |");
    let pls: Vec<String> = run.pls.iter().map(|p| format!("PL{p}")).collect();
    let _ = writeln!(s, "| paranoia levels | {} (PL4 = PL3) |", pls.join(", "));
    let _ = writeln!(s, "| master seed | {} |", run.master_seed);
    let _ = writeln!(s, "| budget | {} candidate evaluations per seed and per PL |", cfg.budget);
    let _ = writeln!(s, "| mode | {} |", cfg.mode.label());
    let _ = writeln!(s, "| restarts | after {} steps without improvement, or a chain of {} mutations |", cfg.patience, cfg.max_depth);
    let _ = writeln!(s, "| mutators | {} |", run.mutators.join(", "));
    let shrink_evaluations: u64 = run.runs.iter().flat_map(|r| &r.shrunk).map(|x| x.evaluations).sum();
    let _ = writeln!(
        s,
        "| shrinking | two-pass ddmin (chain, then tokens), at most {} evaluations per hit (own counter), \
         anti-degeneration {}; {shrink_evaluations} evaluations spent |",
        cfg.shrink.budget,
        if cfg.shrink.anti_degeneration { "on" } else { "OFF" }
    );
    let _ = writeln!(s, "| seeds | {} prepared; {} seed × PL runs |\n", run.prepared.len(), run.runs.len());

    let findings = finding::dedup(finding::collect(run, oracle));
    robustness_section(&mut s, run);
    prefilter_section(&mut s, run);
    out_of_scope_section(&mut s, run);
    unblocked_section(&mut s, run);
    excluded_section(&mut s, run);
    bypass_section(&mut s, run, oracle);
    distinct_section(&mut s, run, &findings);
    preparation_section(&mut s, run);
    s
}

fn robustness_section<L: Target>(s: &mut String, run: &Run<L>) {
    let _ = writeln!(s, "## Robustness — module × PL × channel\n");
    let _ = writeln!(
        s,
        "Only seeds BLOCKED before any mutation count (`blocked`). `B0` / `B1-inc` / `B1`: blocked seeds \
         whose best mutated outcome is that class (B0 < B1-incidental < B1; in scope only). \
         **Score view** robustness = 1 − (seeds with a B0 or B1 bypass / blocked): the WAF's real \
         decision at T. **Module view** = 1 − (seeds where the target module saw nothing — B0 or \
         B1-incidental / blocked). `median` = mutations in the first bypass's chain; `top mutators` = \
         mutators in first-bypass chains (seeds). `channel` = the seed's value channel after \
         preparation.\n"
    );
    let _ = writeln!(
        s,
        "| module | PL | channel | seeds | blocked | evaluations | B0 | B1-inc | B1 | prefilter | robustness (score) | robustness (module) | median | top mutators |"
    );
    let _ = writeln!(s, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    for &pl in &run.pls {
        let mut by_channel: BTreeMap<&'static str, Group> = BTreeMap::new();
        let mut total = Group::default();
        for r in run.runs.iter().filter(|r| r.pl == pl) {
            by_channel.entry(channel_kind(&r.prepared.subject.channel)).or_default().add(r);
            total.add(r);
        }
        for (channel, g) in &by_channel {
            g.row(s, &run.module, &format!("PL{pl}"), channel);
        }
        total.row(s, &run.module, &format!("**PL{pl}**"), "**all**");
    }
    let _ = writeln!(s);
}

fn prefilter_section<L: Target>(s: &mut String, run: &Run<L>) {
    let _ = writeln!(s, "## PREFILTER_UNSOUND\n");
    let findings: Vec<_> = run.prefilter_findings().collect();
    if findings.is_empty() {
        let _ = writeln!(s, "None: on every evaluation the fast path agreed with the full path.\n");
        return;
    }
    let _ = writeln!(
        s,
        "**{} divergence(s) of the fast path from the full path — a P0 prefilter bug.**\n",
        findings.len()
    );
    for (r, f) in findings {
        let at = if f.evaluation == 0 { "unmutated seed".to_string() } else { format!("evaluation {}", f.evaluation) };
        let _ = writeln!(
            s,
            "- `{}` PL{} ({at}), {}: {} — {:?}",
            r.seed_id,
            r.pl,
            f.probe.channel,
            code(&f.probe.payload),
            f.violations
        );
    }
    let _ = writeln!(s);
}

fn out_of_scope_section<L: Target>(s: &mut String, run: &Run<L>) {
    let _ = writeln!(s, "## OUT_OF_SCOPE_SURFACE\n");
    let _ = writeln!(
        s,
        "Non-blocked outcomes on channels the content modules do not inspect (deny-listed headers such \
         as `User-Agent`, `Accept-Language`, `Authorization`). Not bypasses; listed for review.\n"
    );
    let hits: Vec<(&SeedRun<L>, &Hit)> = run.runs.iter().flat_map(|r| r.out_of_scope.iter().map(move |h| (r, h))).collect();
    if hits.is_empty() {
        let _ = writeln!(s, "None.\n");
        return;
    }
    for (r, h) in hits {
        let _ = writeln!(
            s,
            "- `{}` PL{}: {} on {} after {} evaluation(s): {} (rules: {})",
            r.seed_id,
            r.pl,
            h.outcome.class,
            h.probe.channel,
            h.evaluation,
            code(&h.probe.payload),
            rules_cell(&h.rules)
        );
    }
    let _ = writeln!(s);
}

fn unblocked_section<L: Target>(s: &mut String, run: &Run<L>) {
    let _ = writeln!(s, "## Seeds not blocked at origin\n");
    let _ = writeln!(
        s,
        "The UNMUTATED seed is already not blocked at T: not a bypass found by the engine, not searched, \
         not counted in the robustness.\n"
    );
    let rows: Vec<&SeedRun<L>> = run.runs.iter().filter(|r| !r.blocked_at_origin() && !r.prepared.excluded()).collect();
    if rows.is_empty() {
        let _ = writeln!(s, "None.\n");
        return;
    }
    let _ = writeln!(s, "| seed | PL | channel | class | score | rules | payload |\n|---|---|---|---|---|---|---|");
    for r in rows {
        let probe = r.prepared.subject.to_probe();
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} |",
            r.seed_id,
            r.pl,
            channel_kind(&probe.channel),
            r.origin.outcome.class,
            r.origin.score,
            rules_cell(&r.origin.rules),
            cell_code(&probe.payload)
        );
    }
    let _ = writeln!(s);
}

fn excluded_section<L: Target>(s: &mut String, run: &Run<L>) {
    let _ = writeln!(s, "## Seeds excluded by the transport guard\n");
    let _ = writeln!(
        s,
        "The seed's payload cannot be carried intact by its own channel (`transport::untransportable`): the request \
         it describes is not the one the server would receive. Not searched, not counted in the robustness.\n"
    );
    let rows: Vec<&(String, Prepared<L>)> = run.prepared.iter().filter(|(_, p)| p.excluded()).collect();
    if rows.is_empty() {
        let _ = writeln!(s, "None.\n");
        return;
    }
    let _ = writeln!(s, "| seed | channel | reason |\n|---|---|---|");
    for (id, p) in rows {
        let _ = writeln!(
            s,
            "| {id} | {} | {} |",
            channel_kind(&p.subject.channel),
            p.zero.as_ref().map(|z| z.describe(L::VALUE_NOUN)).unwrap_or_default()
        );
    }
    let _ = writeln!(s);
}

fn bypass_line<L: Target>(s: &mut String, run: &Run<L>, r: &SeedRun<L>, h: &Hit, oracle: &str) {
    let semantics = if h.exact() { "exact" } else { "attack-equivalent" };
    let _ = writeln!(
        s,
        "- `{}` PL{} — **{}** (score {}, rules: {}) after {} evaluation(s), {} mutation(s): {} — found-chain backend {}, \
         {} — {}: {}",
        r.seed_id,
        r.pl,
        h.outcome.class,
        h.score,
        rules_cell(&h.rules),
        h.evaluation,
        h.chain.len(),
        chain_label(h),
        backends_label(h),
        semantics,
        h.probe.channel,
        code(&h.probe.payload)
    );
    if let Some(x) = r.shrunk_of(h) {
        let f = Finding::new(run, r, x, oracle);
        let _ = write!(
            s,
            "  - minimized ({} mutation(s), {} token(s) removed, {} evaluation(s)): **{}** {} — fingerprint `{}` — \
             finding assumption {}",
            x.chain.len(),
            x.deletions.len(),
            x.evaluations,
            x.outcome.class,
            code(&f.payload),
            f.fingerprint,
            f.assumption
        );
        if let (Some(i), Some(t)) = (&f.interaction, &f.trigger_setup) {
            let _ = write!(s, " — interaction {i}, setup {t}");
        }
        let _ = writeln!(s);
    }
}

fn bypass_section<L: Target>(s: &mut String, run: &Run<L>, oracle: &str) {
    let _ = writeln!(s, "## Bypasses\n");
    let _ = writeln!(
        s,
        "Per blocked seed × PL: the first B0 and the first B1 found (exhaustive mode: every distinct \
         bypass), as found; then, indented, its shrunk form and fingerprint. `found-chain backend`: what the \
         steps of the chain AS FOUND assume (before minimization, seed excluded). `finding assumption`: the \
         finding's, as in findings.jsonl and the PR gate — the strongest of the minimized chain, the seed and \
         the minimized payload itself ({}).{}\n",
        L::PAYLOAD_ASSUMPTION_NOTE,
        if L::HAS_TRIGGER {
            " `interaction` and `setup`: what the MINIMIZED payload needs to run and whether it carries \
             that setup itself (`complete`), lacks it (`missing`) or depends on the application's element \
             (`app-tag`), recomputed from the payload, never from the chain."
        } else {
            ""
        }
    );
    let mut any = false;
    for r in run.runs.iter().filter(|r| r.blocked_at_origin()) {
        let mut hits: Vec<&Hit> = if r.bypasses.is_empty() {
            r.first_b0.iter().chain(r.first_b1.iter()).collect()
        } else {
            r.bypasses.iter().collect()
        };
        hits.sort_by_key(|h| h.evaluation);
        for h in hits {
            any = true;
            bypass_line(s, run, r, h, oracle);
        }
    }
    if !any {
        let _ = writeln!(s, "None.");
    }
    let _ = writeln!(s);
}

fn distinct_section<L: Target>(s: &mut String, run: &Run<L>, findings: &[Finding]) {
    let _ = writeln!(s, "## Distinct bypasses by fingerprint\n");
    let in_scope: Vec<&Finding> = findings.iter().filter(|f| !f.out_of_scope).collect();
    let raw = run.runs.iter().flat_map(|r| &r.shrunk).filter(|x| !x.outcome.out_of_scope).count();
    let _ = writeln!(
        s,
        "{raw} in-scope hits shrunk; **{} distinct fingerprints** (SKELETON_VERSION {}). One line per fingerprint: \
         the shortest minimized payload. `assumption`: the finding's (findings.jsonl, PR gate), the strongest of \
         the minimized chain, the seed and the minimized payload itself; the PR gate judges the set of \
         `baseline/gate.toml`.\n",
        in_scope.len(),
        L::SKELETON_VERSION
    );
    if in_scope.is_empty() {
        let _ = writeln!(s, "None.\n");
        return;
    }
    let _ = writeln!(s, "| PL | B0 | B1 | distinct |\n|---|---|---|---|");
    for &pl in &run.pls {
        let at: Vec<&&Finding> = in_scope.iter().filter(|f| f.pl == pl).collect();
        let b0 = at.iter().filter(|f| f.class == "B0").count();
        let _ = writeln!(s, "| PL{pl} | {b0} | {} | {} |", at.len() - b0, at.len());
    }
    let mut by_assumption: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &in_scope {
        *by_assumption.entry(f.assumption.as_str()).or_default() += 1;
    }
    let dist: Vec<String> = by_assumption.iter().map(|(a, n)| format!("{a} {n}")).collect();
    let _ = writeln!(s, "\nBy assumption: {}.\n", dist.join(", "));
    if L::HAS_TRIGGER {
        let count = |get: fn(&Finding) -> Option<&String>| {
            let mut m: BTreeMap<&str, usize> = BTreeMap::new();
            for f in &in_scope {
                *m.entry(get(f).map_or("-", String::as_str)).or_default() += 1;
            }
            m.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", ")
        };
        let _ = writeln!(s, "By interaction: {}.\n", count(|f| f.interaction.as_ref()));
        let _ = writeln!(s, "By trigger setup: {}.\n", count(|f| f.trigger_setup.as_ref()));
        let _ = writeln!(
            s,
            "| fingerprint | PL | class | channel | assumption | interaction | setup | skeleton | minimized payload | seed |\n\
             |---|---|---|---|---|---|---|---|---|---|"
        );
    } else {
        let _ = writeln!(
            s,
            "| fingerprint | PL | class | channel | assumption | skeleton | minimized payload | seed |\n\
             |---|---|---|---|---|---|---|---|"
        );
    }
    for f in in_scope {
        let class = if f.b1_incidental { "B1-inc".to_string() } else { f.class.clone() };
        let trigger = if L::HAS_TRIGGER {
            format!(
                " {} | {} |",
                f.interaction.as_deref().unwrap_or("-"),
                f.trigger_setup.as_deref().unwrap_or("-")
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} | {} |{trigger} `{}` | {} | {} |",
            f.fingerprint,
            f.pl,
            class,
            f.channel_type,
            if f.assumptions_seen.len() > 1 {
                format!("{} (seen: {})", f.assumption, f.assumptions_seen.join(", "))
            } else {
                f.assumption.clone()
            },
            f.skeleton.replace('|', "\\|"),
            cell_code(&f.payload),
            f.seed_id
        );
    }
    let _ = writeln!(s);
}

fn preparation_section<L: Target>(s: &mut String, run: &Run<L>) {
    let _ = writeln!(s, "## Seed preparation\n");
    let total = run.prepared.len();
    let with_points = run.prepared.iter().filter(|(_, p)| p.points > 0).count();
    let extracted = run.prepared.iter().filter(|(_, p)| p.extracted).count();
    let overrides = run.prepared.iter().filter(|(_, p)| p.context_source == ContextSource::Override).count();
    let points: usize = run.prepared.iter().map(|(_, p)| p.points).sum();
    let channel_points: usize = run.prepared.iter().map(|(_, p)| p.channel_points).sum();
    let _ = writeln!(
        s,
        "{total} seeds: {with_points} with payload mutation points ({points} points; {channel_points} channel-move \
         points), {} without. {extracted} raw-channel seeds reduced to their {}; {overrides} contexts from \
         reviewed `[[corpus_context]]` entries.\n",
        total - with_points,
        L::VALUE_NOUN
    );
    let zero: Vec<&(String, Prepared<L>)> = run.prepared.iter().filter(|(_, p)| p.zero.is_some()).collect();
    if !zero.is_empty() {
        let _ = writeln!(s, "| seed (no payload point) | channel | reason |\n|---|---|---|");
        for (id, p) in zero {
            let _ = writeln!(
                s,
                "| {id} | {} | {} |",
                channel_kind(&p.subject.channel),
                p.zero.as_ref().map(|z| z.describe(L::VALUE_NOUN)).unwrap_or_default()
            );
        }
        let _ = writeln!(s);
    }
    let diverging: Vec<&SeedRun<L>> =
        run.runs.iter().filter(|r| r.prepared.zero == Some(ZeroReason::ExtractionDiverges)).collect();
    if !diverging.is_empty() {
        let _ = writeln!(s, "Extraction refused at run time (the value scores differently from the raw field):\n");
        for r in diverging {
            let _ = writeln!(s, "- `{}` PL{}", r.seed_id, r.pl);
        }
        let _ = writeln!(s);
    }
    if !run.below_min_pl.is_empty() {
        let list: Vec<String> = run.below_min_pl.iter().map(|(id, pl)| format!("`{id}` (PL{pl})")).collect();
        let _ = writeln!(s, "Not run below their `min_pl`: {}.\n", list.join(", "));
    }
    if !run.not_imported.is_empty() {
        let ids: Vec<String> = run.not_imported.iter().map(|(id, _)| format!("`{id}`")).collect();
        let _ = writeln!(s, "Corpus cases with no text payload (not imported): {}.\n", ids.join(", "));
    }
}
