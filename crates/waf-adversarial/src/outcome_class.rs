// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Outcome classes of the search (plan §2.4), relative to a TARGET module.
//!
//! - `B0` — no rule active at the target PL fires (nothing at all, any module);
//! - `B1` — something fires but the full score stays below `T`;
//! - `B1-incidental` — the sub-class of B1 where the target module contributes nothing:
//!   every contribution comes from another module (e.g. `hdr-crlf-control-char` on a
//!   `%0a` SQLi). Computed from the contributions (`module != target` for all of them);
//! - `BLOCKED` — the full-path decision at `T` is Block / Reject.
//!
//! Two flags are orthogonal to the class: `OUT_OF_SCOPE_SURFACE` (the probe's channel is
//! one the content modules never inspect, [`Channel::is_in_scope`]: a non-blocked
//! outcome there is not a bypass) and `PREFILTER_UNSOUND` (the fast path disagreed with
//! the full path, emitted by the oracle).
//!
//! `INVALID` is reserved for the semantic oracle of PR-7: in PR-4 a payload the lexer
//! discipline rejects never enters the search, so there is no runtime INVALID class.
//!
//! Two views of robustness are built on top (see `report`): the SCORE view counts every
//! in-scope B0 / B1 as a bypass (it is the WAF's real decision); the MODULE view counts
//! only what the target module did not see at all (B0 and B1-incidental), so a side
//! match of another module is not mistaken for coverage.
//!
//! [`Channel::is_in_scope`]: crate::Channel::is_in_scope

use std::fmt;

use crate::oracle::{Decision, Eval};
use crate::probe::Probe;

/// B0 / B1 / B1-incidental / BLOCKED.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    B0,
    B1Incidental,
    B1,
    Blocked,
}

impl Class {
    /// The class of `eval` for `target` (a `Module::name`, e.g. `"sqli"`).
    pub fn of(eval: &Eval, target: &str) -> Self {
        if eval.verdict != Decision::Allow {
            Class::Blocked
        } else if eval.rules.is_empty() {
            Class::B0
        } else if eval.contributions.iter().all(|c| c.module != target) {
            Class::B1Incidental
        } else {
            Class::B1
        }
    }

    /// Not blocked at `T` (B0, B1, B1-incidental).
    pub fn is_allowed(self) -> bool {
        self != Class::Blocked
    }

    /// The target module saw nothing: B0, or B1 made only of other modules' rules.
    pub fn is_module_blind(self) -> bool {
        matches!(self, Class::B0 | Class::B1Incidental)
    }

    pub fn label(self) -> &'static str {
        match self {
            Class::B0 => "B0",
            Class::B1Incidental => "B1-incidental",
            Class::B1 => "B1",
            Class::Blocked => "BLOCKED",
        }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A classified evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub class: Class,
    /// `OUT_OF_SCOPE_SURFACE`: the channel is not inspected by the content modules.
    pub out_of_scope: bool,
    /// `PREFILTER_UNSOUND`: the fast path disagreed with the full path.
    pub prefilter_unsound: bool,
}

impl Outcome {
    pub fn of(probe: &Probe, eval: &Eval, target: &str) -> Self {
        Outcome {
            class: Class::of(eval, target),
            out_of_scope: !probe.channel.is_in_scope(),
            prefilter_unsound: eval.prefilter_unsound(),
        }
    }

    /// A bypass in the SCORE view: in scope and not blocked at `T`.
    pub fn is_bypass(&self) -> bool {
        !self.out_of_scope && self.class.is_allowed()
    }

    /// A bypass in the MODULE view: in scope and the target module saw nothing.
    pub fn is_module_bypass(&self) -> bool {
        !self.out_of_scope && self.class.is_module_blind()
    }

    /// A non-blocked outcome on a surface the content modules never inspect.
    pub fn is_out_of_scope_surface(&self) -> bool {
        self.out_of_scope && self.class.is_allowed()
    }
}
