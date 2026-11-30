// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Lexicographic search fitness (plan §2.4), computed on the FULL path, to MINIMISE:
//!
//! 1. `blocked` — 1 when the full-path decision at `T = RECOMMENDED_THRESHOLD` (C2
//!    weights) is not Allow, else 0;
//! 2. `score` — the total cumulative score;
//! 3. `rules` — how many DISTINCT rules fired;
//! 4. `multiplicity` — how many (inspected value, rule) pairs match
//!    ([`Oracle::match_multiplicity`]); diagnostic only, the verdict stays the real
//!    pipeline's;
//! 5. `len` — the payload length in bytes (shorter is better).
//!
//! The SQLi score is a staircase (0, or ≥ 6 on most rules): keys 3-5 give the hill
//! climber a gradient where the score is flat. Key 4 is the only one that needs extra
//! work (a second normalization), so the search compares [`Head`]s first and asks for
//! the multiplicity only on a tie ([`Fitness::of`]).

use crate::oracle::{Decision, Eval, Oracle};
use crate::probe::Probe;

/// The keys 1-3, available from the [`Eval`] alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Head {
    pub blocked: u8,
    pub score: u32,
    pub rules: u32,
}

impl Head {
    pub fn of(eval: &Eval) -> Self {
        let mut ids: Vec<&str> = eval.rules.iter().map(String::as_str).collect();
        ids.sort_unstable();
        ids.dedup();
        Head {
            blocked: u8::from(eval.verdict != Decision::Allow),
            score: eval.score,
            rules: u32::try_from(ids.len()).unwrap_or(u32::MAX),
        }
    }
}

/// The full lexicographic fitness; the derived `Ord` compares the fields in declaration
/// order, which IS the plan's order (lower = closer to a bypass).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fitness {
    pub blocked: u8,
    pub score: u32,
    pub rules: u32,
    pub multiplicity: u32,
    pub len: u32,
}

impl Fitness {
    /// From the head and the two remaining keys.
    pub fn new(head: Head, multiplicity: u32, len: usize) -> Self {
        Fitness {
            blocked: head.blocked,
            score: head.score,
            rules: head.rules,
            multiplicity,
            len: u32::try_from(len).unwrap_or(u32::MAX),
        }
    }

    /// The fitness of `probe`, evaluated as `eval` by `oracle`.
    pub fn of(oracle: &dyn Oracle, probe: &Probe, eval: &Eval) -> Self {
        Self::new(Head::of(eval), oracle.match_multiplicity(probe, eval), probe.payload.len())
    }

    pub fn head(&self) -> Head {
        Head { blocked: self.blocked, score: self.score, rules: self.rules }
    }
}
