// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `--replay` (plan §2.6): re-execute a finding from its seed and check that everything
//! it records still holds, byte for byte.
//!
//! 1. the seed (by id, from the same seed files) is prepared again and must start from
//!    the recorded `seed_payload` and context;
//! 2. the minimized chain is re-executed step by step from each recorded PRNG state
//!    ([`replay_chain`]): every step must pick the recorded point and carry the recorded
//!    backend, and the result must be `chain_payload`;
//! 3. the token deletions are applied: the result must be `payload`, on `channel`;
//! 4. the payload is evaluated again on the oracle at the recorded PL: class,
//!    B1-incidental, out-of-scope, score and rules must coincide;
//! 5. the skeleton and the fingerprint are recomputed and must coincide (a lexer or
//!    skeleton change shows up here even when the WAF did not change), with the skeleton
//!    rules and version of the finding's module ([`Target`]);
//! 6. (XSS) the interaction and the trigger setup are recomputed from the minimized
//!    payload and must coincide.
//!
//! The result is the list of differences, empty when the replay reproduces the finding.

use crate::finding::{channel_type, class_label, fingerprint_at, Finding};
use crate::mutator::Mutator;
use crate::oracle::Oracle;
use crate::outcome_class::{Class, Outcome};
use crate::prepare::prepare;
use crate::seeds::SeedSet;
use crate::shrink::{apply_deletions, replay_chain, StepRef};
use crate::target::Target;

fn diff<T: std::fmt::Debug + PartialEq>(out: &mut Vec<String>, what: &str, recorded: T, replayed: T) {
    if recorded != replayed {
        out.push(format!("{what}:\n    recorded {recorded:?}\n    replayed {replayed:?}"));
    }
}

/// Replay `f` on `oracle` (which must run at `f.pl`). Empty = reproduced exactly.
pub fn replay<L: Target>(f: &Finding, set: &SeedSet, oracle: &dyn Oracle, mutators: &[Box<dyn Mutator<L>>]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(seed) = set.seeds.iter().find(|s| s.id == f.seed_id) else {
        return vec![format!("seed {:?} not found in the seed set", f.seed_id)];
    };
    diff(&mut out, "module", f.module.as_str(), seed.module.as_str());
    let prepared = prepare(seed, set, mutators);
    let start = prepared.subject;
    diff(&mut out, "seed payload", f.seed_payload.clone(), start.payload());
    diff(&mut out, "context", f.context.clone(), start.context.to_string());
    if !out.is_empty() {
        return out;
    }

    let refs: Result<Vec<StepRef<'_>>, String> = f.chain.iter().map(|s| s.as_ref()).collect();
    let refs = match refs {
        Ok(r) => r,
        Err(e) => return vec![e],
    };
    let (chained, points) = match replay_chain(&start, &refs, mutators) {
        Ok(r) => r,
        Err(e) => return vec![format!("chain: {e}")],
    };
    for (k, (step, point)) in f.chain.iter().zip(&points).enumerate() {
        diff(&mut out, &format!("step {k} ({}) backend", step.mutator), step.backend.clone(), point.backend.to_string());
    }
    diff(&mut out, "chain payload", f.chain_payload.clone(), chained.payload());
    let minimized = match apply_deletions(&chained, &f.token_deletions) {
        Ok(s) => s,
        Err(e) => {
            out.push(format!("token deletions: {e}"));
            return out;
        }
    };
    let probe = minimized.to_probe();
    diff(&mut out, "payload", f.payload.as_str(), probe.payload.as_str());
    diff(&mut out, "channel", &f.channel, &probe.channel);
    // The finding's payload must be carried intact by its channel (the engine never
    // produces one that is not; a finding file from before the guard may hold one).
    if let Some(why) = crate::transport::untransportable(&probe.channel, &probe.payload) {
        out.push(format!("transport: the channel {} cannot carry the payload intact ({why})", probe.channel));
    }

    let eval = oracle.eval(&probe);
    let outcome = Outcome::of(&probe, &eval, &f.module);
    diff(&mut out, "class", f.class.as_str(), class_label(outcome.class));
    diff(&mut out, "b1_incidental", f.b1_incidental, outcome.class == Class::B1Incidental);
    diff(&mut out, "out_of_scope", f.out_of_scope, outcome.out_of_scope);
    diff(&mut out, "prefilter_unsound", f.prefilter_unsound, outcome.prefilter_unsound);
    diff(&mut out, "score", f.score, eval.score);
    diff(&mut out, "rules", &f.rules, &eval.rules);

    let skeleton = L::skeleton_of(&minimized.tokens);
    diff(&mut out, "skeleton_version", f.skeleton_version, L::SKELETON_VERSION);
    diff(&mut out, "skeleton", f.skeleton.as_str(), skeleton.as_str());
    let ctype = channel_type(&probe.channel);
    diff(&mut out, "channel_type", f.channel_type.as_str(), ctype.as_str());
    diff(
        &mut out,
        "fingerprint",
        f.fingerprint.clone(),
        fingerprint_at(L::SKELETON_VERSION, class_label(outcome.class), &f.module, &ctype, f.pl, &skeleton),
    );
    let trigger = L::trigger(&minimized);
    diff(&mut out, "interaction", f.interaction.clone(), trigger.map(|t| t.interaction.to_string()));
    diff(&mut out, "trigger_setup", f.trigger_setup.clone(), trigger.map(|t| t.setup.to_string()));
    out
}
