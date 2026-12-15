// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Findings (plan §2.7): one shrunk hit as a machine-readable record, a line of
//! `findings.jsonl`, with its stable FINGERPRINT (plan §2.8).
//!
//! **Fingerprint** = FNV-1a 64 ([`fnv1a64`], explicit bytes: stable across Rust versions
//! and platforms, no `DefaultHasher`) over length-prefixed fields — a domain tag,
//! [`SKELETON_VERSION`], the class, the module, the channel TYPE, the PL and the
//! skeleton —, printed as 16 hex digits:
//! - **class** is the score view, `B0` or `B1`. B1-incidental is a B1 whose rules all
//!   belong to other modules; it is a field of the finding ([`Finding::b1_incidental`]),
//!   not part of the fingerprint: which side module happened to fire is not the technique;
//! - **channel type**, not the parameter name: renaming `id` to `q` must not change the
//!   fingerprint ([`channel_type`]). For headers the name is dropped too: every
//!   inspectable header (`Referer`, `X-Forwarded-*`, custom `x-*`) is read by the content
//!   modules through the same allowlist and the same surface, so `x-adv` vs `Referer` is
//!   not a different technique. The exception is an OUT-OF-SCOPE header, whose name IS
//!   the surface (`User-Agent` vs `Accept-Language`): `header-oos:<name>`, which also keeps
//!   those findings from ever sharing a fingerprint with an in-scope one. Multipart keeps
//!   the part (`name` / `filename` / `value`: three different surfaces).
//!
//! **Ordering**: [`dedup`] sorts by (module, PL, fingerprint) and keeps ONE finding per
//! fingerprint, preferring, in order: the WEAKEST assumption ([`Backend::strength`]: an
//! unconditional variant must not be hidden behind a conditional one with the same
//! fingerprint, which the PR-5b gate would then drop), `exact` before
//! `attack-equivalent`, the shortest minimized payload, and the first in run order (PL,
//! seed load order, discovery order). The kept finding lists every assumption seen for its
//! fingerprint ([`Finding::assumptions_seen`]). `findings.jsonl` is a pure function of the
//! run.

use serde::{Deserialize, Serialize};

use crate::mutator::{Backend, Semantics};
use crate::outcome_class::Class;
use crate::prng::fnv1a64;
use crate::probe::{Channel, MultipartPart};
use crate::report::channel_kind;
use crate::search::{Run, SeedRun, Step};
use crate::shrink::{Shrunk, StepRef};
use crate::skeleton::SKELETON_VERSION;
use crate::target::Target;

/// One step of a minimized chain, as recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainStep {
    pub mutator: String,
    pub form: String,
    /// xoshiro256** state before the step, 4 × 16 hex digits.
    pub rng_state: String,
    /// Index of the point picked, among `of` points.
    pub point: usize,
    pub of: usize,
    /// The point's own position (token index, or S10 target index).
    pub at: usize,
    pub backend: String,
    pub semantics: String,
}

impl ChainStep {
    pub fn of_step(s: &Step) -> Self {
        ChainStep {
            mutator: s.mutator.to_string(),
            form: s.form.to_string(),
            rng_state: s.rng_state.iter().map(|w| format!("{w:016x}")).collect(),
            point: s.index,
            of: s.of,
            at: s.at,
            backend: s.backend.to_string(),
            semantics: semantics_label(s.semantics).to_string(),
        }
    }

    /// The recorded PRNG state, parsed.
    pub fn state(&self) -> Result<[u64; 4], String> {
        let bad = || format!("rng_state {:?} is not 64 hex digits", self.rng_state);
        if self.rng_state.len() != 64 || !self.rng_state.is_ascii() {
            return Err(bad());
        }
        let mut out = [0u64; 4];
        for (k, w) in out.iter_mut().enumerate() {
            *w = u64::from_str_radix(&self.rng_state[k * 16..(k + 1) * 16], 16).map_err(|_| bad())?;
        }
        Ok(out)
    }

    pub fn as_ref(&self) -> Result<StepRef<'_>, String> {
        Ok(StepRef {
            mutator: &self.mutator,
            form: &self.form,
            rng_state: self.state()?,
            index: self.point,
            of: self.of,
            at: self.at,
        })
    }
}

/// One line of `findings.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub module: String,
    pub pl: u8,
    pub fingerprint: String,
    /// `B0` or `B1` (score view).
    pub class: String,
    /// A B1 where the target module contributed nothing.
    pub b1_incidental: bool,
    /// `OUT_OF_SCOPE_SURFACE`: listed, never a bypass.
    pub out_of_scope: bool,
    pub prefilter_unsound: bool,
    pub seed_id: String,
    pub master_seed: u64,
    /// The oracle the run used (`--replay` re-evaluates on the real pipeline only).
    pub oracle: String,
    /// The fingerprint's channel type ([`channel_type`]).
    pub channel_type: String,
    /// The channel's label (`query:id`, `cookie:id`, …).
    pub channel_name: String,
    pub channel: Channel,
    /// The lexer context of the payload (`code`, `in-single`, …).
    pub context: String,
    /// The prepared seed value the chain starts from.
    pub seed_payload: String,
    /// The hit as found, before shrinking, and how it was reached.
    pub found_payload: String,
    pub found_chain: Vec<String>,
    pub found_at_evaluation: u64,
    /// The minimized chain.
    pub chain: Vec<ChainStep>,
    /// The seed with `chain` applied.
    pub chain_payload: String,
    /// Tokens of `chain_payload` removed by the token pass (indices, ascending).
    pub token_deletions: Vec<usize>,
    /// The minimized payload.
    pub payload: String,
    pub score: u32,
    pub rules: Vec<String>,
    /// Every assumption of the chain and of the seed (sorted; `none` alone when none).
    pub backend: Vec<String>,
    /// The strongest of them ([`Backend::strongest`]).
    pub assumption: String,
    /// Every `assumption` seen among the findings with this fingerprint, weakest first
    /// (filled by [`dedup`]; a single finding lists its own).
    pub assumptions_seen: Vec<String>,
    /// `exact` or `attack-equivalent`.
    pub semantics: String,
    pub skeleton: String,
    pub skeleton_version: u32,
    /// Attack features the anti-degeneration invariant kept.
    pub features: Vec<String>,
    /// The de-mutated witness was enforced while shrinking.
    pub witness: bool,
    pub shrink_evaluations: u64,
    /// PR-6b, XSS only (absent — not serialized — for SQLi, so its lines are unchanged):
    /// what the MINIMIZED payload needs to run ([`crate::mutator::Interaction`]:
    /// `none` / `user-gesture` / `navigation`), recomputed from the payload, never taken
    /// from the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction: Option<String>,
    /// PR-6b, XSS only: the state of the trigger's setup in the minimized payload
    /// ([`crate::target::SetupState`]: `complete` / `missing` / `app-tag`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_setup: Option<String>,
}

fn semantics_label(s: Semantics) -> &'static str {
    match s {
        Semantics::Exact => "exact",
        Semantics::AttackEquivalent => "attack-equivalent",
    }
}

/// `B0` or `B1` (B1-incidental is a B1); `BLOCKED` never reaches a finding.
pub fn class_label(c: Class) -> &'static str {
    match c {
        Class::B0 => "B0",
        Class::B1 | Class::B1Incidental => "B1",
        Class::Blocked => "BLOCKED",
    }
}

/// The channel TYPE of the fingerprint (see the module docs).
pub fn channel_type(c: &Channel) -> String {
    match c {
        Channel::Header { name } if !c.is_in_scope() => format!("header-oos:{}", name.to_ascii_lowercase()),
        Channel::Multipart { part, .. } => match part {
            MultipartPart::Name => "multipart-name",
            MultipartPart::Filename => "multipart-filename",
            MultipartPart::Value => "multipart-value",
        }
        .to_string(),
        other => channel_kind(other).to_string(),
    }
}

/// The fingerprint at the current [`SKELETON_VERSION`].
pub fn fingerprint(class: &str, module: &str, channel_type: &str, pl: u8, skeleton: &str) -> String {
    fingerprint_at(SKELETON_VERSION, class, module, channel_type, pl, skeleton)
}

/// The fingerprint at an explicit skeleton version.
pub fn fingerprint_at(version: u32, class: &str, module: &str, channel_type: &str, pl: u8, skeleton: &str) -> String {
    let mut bytes = Vec::new();
    let mut field = |b: &[u8]| {
        bytes.extend_from_slice(&(b.len() as u64).to_le_bytes());
        bytes.extend_from_slice(b);
    };
    field(b"waf-adversarial/fingerprint");
    field(&version.to_le_bytes());
    field(class.as_bytes());
    field(module.as_bytes());
    field(channel_type.as_bytes());
    field(&[pl]);
    field(skeleton.as_bytes());
    format!("{:016x}", fnv1a64(&bytes))
}

/// The assumptions of a chain, of the seed and of the minimized payload itself
/// ([`crate::shrink::payload_backends`]): sorted, deduplicated, `[None]` if empty.
pub fn backends(chain: &[Step], seed: Backend, payload: &[Backend]) -> Vec<Backend> {
    let mut b: Vec<Backend> = chain
        .iter()
        .map(|s| s.backend)
        .chain(std::iter::once(seed))
        .chain(payload.iter().copied())
        .filter(|b| *b != Backend::None)
        .collect();
    b.sort();
    b.dedup();
    if b.is_empty() {
        b.push(Backend::None);
    }
    b
}

impl Finding {
    /// The finding of one shrunk hit of `r` (a seed run of `run`). Skeleton, skeleton
    /// version, payload assumptions and (XSS) trigger come from the grammar `L`, computed on
    /// the minimized payload.
    pub fn new<L: Target>(run: &Run<L>, r: &SeedRun<L>, s: &Shrunk<L>, oracle: &str) -> Self {
        let probe = s.probe();
        let ctype = channel_type(&probe.channel);
        let skeleton = L::skeleton_of(&s.subject.tokens);
        let class = class_label(s.outcome.class);
        let backend = backends(&s.chain, r.seed_backend, &L::payload_backends(&s.subject.tokens));
        let trigger = L::trigger(&s.subject);
        Finding {
            module: run.module.clone(),
            pl: r.pl,
            fingerprint: fingerprint_at(L::SKELETON_VERSION, class, &run.module, &ctype, r.pl, &skeleton),
            class: class.to_string(),
            b1_incidental: s.outcome.class == Class::B1Incidental,
            out_of_scope: s.outcome.out_of_scope,
            prefilter_unsound: s.outcome.prefilter_unsound,
            seed_id: r.seed_id.clone(),
            master_seed: run.master_seed,
            oracle: oracle.to_string(),
            channel_type: ctype,
            channel_name: probe.channel.to_string(),
            channel: probe.channel.clone(),
            context: s.subject.context.to_string(),
            seed_payload: r.prepared.subject.payload(),
            found_payload: s.hit.probe.payload.clone(),
            found_chain: s.hit.chain.iter().map(|st| format!("{}:{}", st.mutator, st.form)).collect(),
            found_at_evaluation: s.hit.evaluation,
            chain: s.chain.iter().map(ChainStep::of_step).collect(),
            chain_payload: s.chain_subject.payload(),
            token_deletions: s.deletions.clone(),
            payload: probe.payload,
            score: s.score,
            rules: s.rules.clone(),
            backend: backend.iter().map(Backend::to_string).collect(),
            assumption: Backend::strongest(&backend).to_string(),
            assumptions_seen: vec![Backend::strongest(&backend).to_string()],
            semantics: if s.chain.iter().all(|st| st.semantics == Semantics::Exact) {
                "exact".to_string()
            } else {
                "attack-equivalent".to_string()
            },
            skeleton,
            skeleton_version: L::SKELETON_VERSION,
            features: s.features.iter().map(|f| f.label().to_string()).collect(),
            witness: s.witness,
            shrink_evaluations: s.evaluations,
            interaction: trigger.map(|t| t.interaction.to_string()),
            trigger_setup: trigger.map(|t| t.setup.to_string()),
        }
    }

    /// One JSON line (no trailing newline).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a finding always serializes")
    }

    /// Parse the text of a findings file that holds exactly ONE finding (blank lines
    /// ignored).
    pub fn parse_one(text: &str) -> Result<Finding, String> {
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        match lines.as_slice() {
            [line] => serde_json::from_str(line).map_err(|e| format!("not a finding: {e}")),
            [] => Err("no finding in the file".to_string()),
            more => Err(format!("{} findings in the file: --replay takes exactly one line", more.len())),
        }
    }
}

/// Every finding of `run`, undeduplicated, in run order (PL, seed load order, discovery).
pub fn collect<L: Target>(run: &Run<L>, oracle: &str) -> Vec<Finding> {
    run.runs.iter().flat_map(|r| r.shrunk.iter().map(move |s| Finding::new(run, r, s, oracle))).collect()
}

/// [`Backend::strength`] of an assumption label (`none`, `mysql`, `app-decodes-base64`,
/// …); an unknown label counts as the strongest.
pub fn assumption_strength(label: &str) -> u8 {
    use crate::mutator::Encoding;
    const KNOWN: [Backend; 15] = [
        Backend::None,
        Backend::MySql,
        Backend::Postgres,
        Backend::MultiStatement,
        Backend::Mssql,
        Backend::Sqlite,
        Backend::DoubleDecode,
        Backend::Base64Url,
        Backend::HppConcat,
        Backend::Iis,
        Backend::AppDecode(Encoding::Base64),
        Backend::AppDecode(Encoding::Percent),
        Backend::LegacyBrowser,
        Backend::AppStripsMarkup,
        Backend::Postgres14,
    ];
    KNOWN.iter().find(|b| b.to_string() == label).map_or(u8::MAX, |b| b.strength())
}

/// Sort by (module, PL, fingerprint) and keep one finding per fingerprint, preferring
/// the weakest assumption, then `exact` semantics, then the shortest payload, then the
/// first in the input order (the sort is stable). The kept finding's
/// `assumptions_seen` lists the assumptions of every finding of its fingerprint.
pub fn dedup(mut findings: Vec<Finding>) -> Vec<Finding> {
    let key = |f: &Finding| {
        (
            f.module.clone(),
            f.pl,
            f.fingerprint.clone(),
            assumption_strength(&f.assumption),
            f.semantics != "exact",
            f.payload.len(),
        )
    };
    findings.sort_by_cached_key(key);
    let mut out: Vec<Finding> = Vec::with_capacity(findings.len());
    for f in findings {
        match out.last_mut() {
            Some(kept) if kept.module == f.module && kept.pl == f.pl && kept.fingerprint == f.fingerprint => {
                kept.assumptions_seen.extend(f.assumptions_seen);
            }
            _ => out.push(f),
        }
    }
    for f in &mut out {
        f.assumptions_seen.sort_by(|a, b| (assumption_strength(a), a).cmp(&(assumption_strength(b), b)));
        f.assumptions_seen.dedup();
    }
    out
}

/// `findings.jsonl`: one line per finding, `\n`-terminated.
pub fn to_jsonl(findings: &[Finding]) -> String {
    findings.iter().map(|f| f.to_json() + "\n").collect()
}
