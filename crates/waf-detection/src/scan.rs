// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! [`ScanSet`]: the multi-pattern scan of the datapath (FIX-DOS-PRODUCT).
//!
//! One `RegexSet` over a whole rule table is one lazy DFA, whose states are the combinations of
//! what every rule is half-way through. Rules with an unbounded run after a short opener stay
//! alive once started, so on a hostile value the states multiply, the cache is cleared again and
//! again, and the `regex` crate gives up and finishes on the PikeVM: seconds per MB. It also
//! keeps the clear counter with the cache, so one such value slows the requests that follow.
//!
//! A `ScanSet` gives the same answers with a bounded cost:
//!
//! - **Parts.** A rule is split at its top-level alternation: `A|B` matches a value exactly when
//!   `A` matches it or `B` does, so a hit of any part is a hit of its rule.
//! - **Groups.** The parts are packed into several lazy DFAs ([`crate::scan_groups`]), so that the
//!   rules that multiply each other's states are apart.
//! - **Fallback.** If a group's cache still fills faster than it is used, the group's parts are
//!   scanned one at a time. A part alone has no other rule to multiply with.
//! - **Caches.** They belong to this module, not to the engine. One that has been cleared, or
//!   that grew past [`RETAIN_BYTES`], is not handed to the next request.

use std::sync::{Mutex, OnceLock, PoisonError};

use regex_automata::hybrid::dfa::{Cache, Config, DFA};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::{prefilter::Prefilter, syntax};
use regex_automata::{meta, Input, MatchError, MatchErrorKind, MatchKind, PatternSet};
use regex_syntax::hir::literal::{Extractor, Seq};
use regex_syntax::hir::{Hir, HirKind};

/// A group gives up once its cache has been cleared this many times in one request...
const GIVE_UP_CLEARS: usize = 1;
/// ...and the last fill served fewer than this many bytes per state. Building a state costs about
/// as much as scanning this many bytes with the group's parts one at a time.
const GIVE_UP_BYTES_PER_STATE: usize = 30;

/// A cache larger than this is dropped at the end of the request that grew it: the memory one
/// hostile request makes a worker use does not stay.
pub const RETAIN_BYTES: usize = 4 << 20;

/// Compiled-size limit of a group's automaton (the `regex` default of `size_limit`).
const NFA_SIZE_LIMIT: usize = 10 << 20;

/// See [`jump`]: the most literals the engine's vectorized search takes.
const MAX_JUMP_LITERALS: usize = 64;

/// Why a [`ScanSet`] could not be built.
#[derive(Debug)]
pub struct BuildError(String);

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

/// The branches of a pattern's top-level alternation (the pattern itself when it has none).
/// Together they match exactly what the pattern matches.
fn split(hir: &Hir) -> Vec<Hir> {
    match hir.kind() {
        HirKind::Alternation(branches) => branches.iter().flat_map(split).collect(),
        HirKind::Capture(c) => split(&c.sub),
        _ => vec![hir.clone()],
    }
}

/// The parts `pattern` is split into, in source order.
pub fn parts(pattern: &str) -> Result<Vec<Hir>, BuildError> {
    let hir = syntax::parse(pattern).map_err(|e| BuildError(e.to_string()))?;
    Ok(split(&hir))
}

/// The search that jumps from one possible match start to the next, when every match of `hirs`
/// starts with one of a few literals. With more than [`MAX_JUMP_LITERALS`] the engine would use
/// Aho-Corasick for it, which is slower than the lazy DFA itself (4.4 against 1.5 ms/MB).
fn jump(hirs: &[&Hir]) -> Option<Prefilter> {
    let mut literals = Seq::empty();
    for hir in hirs {
        literals.union(&mut Extractor::new().extract(hir));
    }
    literals.sort();
    literals.dedup();
    literals.literals().filter(|l| l.len() <= MAX_JUMP_LITERALS).and_then(|l| Prefilter::new(MatchKind::All, l))
}

struct Part {
    /// Index of the rule this part comes from.
    rule: usize,
    hir: Hir,
    /// The part on its own, for the fallback. Compiled on first use.
    alone: OnceLock<meta::Regex>,
}

impl Part {
    fn alone(&self, budget: usize) -> &meta::Regex {
        self.alone.get_or_init(|| {
            meta::Builder::new()
                .configure(
                    meta::Config::new()
                        // Not `None`: without the match bounds the engines that take over from the
                        // lazy DFA have nothing to report, and a search finds no match.
                        .which_captures(WhichCaptures::Implicit)
                        .hybrid_cache_capacity(budget)
                        // No limit: the part already compiled within its group's.
                        .nfa_size_limit(None),
                )
                .build_from_hir(&self.hir)
                .expect("a part of a compiled pattern compiles")
        })
    }
}

struct Group {
    parts: Vec<Part>,
    /// `None` when not even the smallest usable cache fits the budget: always scanned by parts.
    dfa: Option<DFA>,
}

impl Group {
    fn new(parts: Vec<Part>, budget: usize) -> Result<Self, BuildError> {
        let dfa = Self::automaton(&parts, budget)?;
        Ok(Self { parts, dfa })
    }

    fn automaton(parts: &[Part], budget: usize) -> Result<Option<DFA>, BuildError> {
        let hirs: Vec<&Hir> = parts.iter().map(|p| &p.hir).collect();
        let nfa = thompson::Compiler::new()
            .configure(
                thompson::Config::new()
                    .utf8(true)
                    .shrink(false)
                    .which_captures(WhichCaptures::None)
                    .nfa_size_limit(Some(NFA_SIZE_LIMIT)),
            )
            .build_many_from_hir(&hirs)
            .map_err(|e| BuildError(e.to_string()))?;
        let jump = jump(&hirs);
        let dfa = DFA::builder()
            .configure(
                Config::new()
                    .specialize_start_states(jump.is_some())
                    .prefilter(jump)
                    .match_kind(MatchKind::All)
                    // Imported CRS patterns may hold a Unicode `\b`: the DFA then quits at the
                    // first non-ASCII byte and the parts take over.
                    .unicode_word_boundary(true)
                    .cache_capacity(budget)
                    .minimum_cache_clear_count(Some(GIVE_UP_CLEARS))
                    .minimum_bytes_per_state(Some(GIVE_UP_BYTES_PER_STATE)),
            )
            .build_from_nfa(nfa)
            .ok();
        Ok(dfa)
    }
}

/// The scan state of one group: kept between requests while it stays small and useful.
struct GroupCache {
    /// `None` once the group gave up: the rest of the request is scanned by parts. Starting again
    /// from an empty cache would let a request fill it, and give up, at every value.
    dfa: Option<Cache>,
    hits: PatternSet,
    /// Caches of the parts on their own, made when the group first falls back. Never kept past
    /// the request: their engines count clears too.
    parts: Vec<Option<meta::Cache>>,
    /// The DFA cache was cleared, so its counter and its contents reflect an unusual value.
    cleared: bool,
}

/// Many patterns scanned together; see the module documentation.
pub struct ScanSet {
    groups: Vec<Group>,
    rules: usize,
    budget: usize,
    /// Idle scan states: at most one per request that ran at the same time.
    idle: Mutex<Vec<Vec<Option<GroupCache>>>>,
}

impl ScanSet {
    /// Compile `patterns` as one group.
    pub fn single<'p>(patterns: impl IntoIterator<Item = &'p str>, budget: usize) -> Result<Self, BuildError> {
        let rules: Vec<(&str, &str)> = patterns.into_iter().map(|p| ("", p)).collect();
        Self::build(&rules, |_, parts| vec![0; parts], budget)
    }

    /// Compile `patterns`, whose number and size are not known in advance (an operator's rule
    /// file), as one group, or halved into as many as it takes for each to compile within the
    /// limits and to need at most half of its cache.
    pub fn fitted<'p>(patterns: impl IntoIterator<Item = &'p str>, budget: usize) -> Result<Self, BuildError> {
        fn fit(mut parts: Vec<Part>, budget: usize, out: &mut Vec<Group>) -> Result<(), BuildError> {
            // The same margin `tests/dfa_cache_budget.rs` requires of the native groups.
            let fits = |dfa: &DFA| {
                let least = dfa.get_config().get_minimum_cache_capacity(dfa.get_nfa());
                least.is_ok_and(|bytes| bytes <= budget / 2)
            };
            if parts.len() > 1 && !Group::automaton(&parts, budget).is_ok_and(|dfa| dfa.as_ref().is_some_and(fits)) {
                let rest = parts.split_off(parts.len() / 2);
                fit(parts, budget, out)?;
                return fit(rest, budget, out);
            }
            out.push(Group::new(parts, budget)?);
            Ok(())
        }
        let mut all = Vec::new();
        let mut rules = 0;
        for pattern in patterns {
            all.extend(parts(pattern)?.into_iter().map(|hir| Part { rule: rules, hir, alone: OnceLock::new() }));
            rules += 1;
        }
        let mut groups = Vec::new();
        fit(all, budget, &mut groups)?;
        Ok(Self { groups, rules, budget, idle: Mutex::new(Vec::new()) })
    }

    /// Compile `(rule id, pattern)` rules, each part in the group that `table` gives it. A rule
    /// the table does not describe is still scanned, in a group of its own: a missing row costs
    /// time, never a detection (and fails `tests/scan_groups.rs`).
    pub fn grouped(rules: &[(&str, &str)], table: &[(&str, &[u8])], budget: usize) -> Result<Self, BuildError> {
        let spare = usize::from(u8::MAX) + 1;
        Self::build(
            rules,
            |rule, parts| match table.iter().find(|(id, _)| *id == rules[rule].0) {
                Some((_, groups)) if groups.len() == parts => groups.iter().map(|g| usize::from(*g)).collect(),
                _ => vec![spare + rule; parts],
            },
            budget,
        )
    }

    fn build(
        rules: &[(&str, &str)],
        group_of: impl Fn(usize, usize) -> Vec<usize>,
        budget: usize,
    ) -> Result<Self, BuildError> {
        let mut groups: std::collections::BTreeMap<usize, Vec<Part>> = std::collections::BTreeMap::new();
        for (rule, (_, pattern)) in rules.iter().enumerate() {
            let parts = parts(pattern)?;
            for (group, hir) in group_of(rule, parts.len()).into_iter().zip(parts) {
                groups.entry(group).or_default().push(Part { rule, hir, alone: OnceLock::new() });
            }
        }
        let groups = groups.into_values().map(|parts| Group::new(parts, budget)).collect::<Result<_, _>>()?;
        Ok(Self { groups, rules: rules.len(), budget, idle: Mutex::new(Vec::new()) })
    }

    /// Number of rules.
    pub fn len(&self) -> usize {
        self.rules
    }

    /// `true` when the set holds no rule (and therefore matches nothing).
    pub fn is_empty(&self) -> bool {
        self.rules == 0
    }

    /// Start scanning: take one scanner per request and use it for every value.
    pub fn scanner(&self) -> Scanner<'_> {
        let caches = self.idle.lock().unwrap_or_else(PoisonError::into_inner).pop();
        Scanner { set: self, caches: caches.unwrap_or_else(|| self.groups.iter().map(|_| None).collect()) }
    }

    /// Indices of the rules that match at least one of `values`, sorted.
    pub fn all_matches(&self, values: impl Iterator<Item = impl AsRef<str>>) -> Vec<usize> {
        let mut matched = vec![false; self.rules];
        let mut scanner = self.scanner();
        for v in values {
            scanner.matches(v.as_ref(), &mut matched);
        }
        matched.iter().enumerate().filter_map(|(i, &hit)| hit.then_some(i)).collect()
    }

    /// Scan `value` with every group from a fresh cache and report how each one fared: what
    /// `tests/dfa_cache_budget.rs` checks. Not used on the datapath.
    pub fn probe(&self, value: &str) -> Vec<Probe> {
        self.groups
            .iter()
            .map(|group| {
                let mut cache = GroupCache::new(group);
                let (Some(dfa), Some(c)) = (&group.dfa, &mut cache.dfa) else {
                    return Probe { clears: 0, gave_up: true, cache_bytes: 0 };
                };
                let gave_up = dfa.try_which_overlapping_matches(c, &Input::new(value), &mut cache.hits).is_err();
                Probe { clears: c.clear_count(), gave_up, cache_bytes: c.memory_usage() }
            })
            .collect()
    }

    /// Memory held by the scan states kept for the next requests.
    pub fn idle_cache_bytes(&self) -> usize {
        let idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.iter().flatten().flatten().filter_map(|c| c.dfa.as_ref()).map(Cache::memory_usage).sum()
    }

    /// The patterns of each group, with the index of the rule each one comes from.
    pub fn groups(&self) -> impl Iterator<Item = Vec<(usize, String)>> + '_ {
        self.groups.iter().map(|g| g.parts.iter().map(|p| (p.rule, p.hir.to_string())).collect())
    }
}

/// How one group fared on one value ([`ScanSet::probe`]).
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    /// Times the lazy-DFA cache was cleared.
    pub clears: usize,
    /// The group gave up and its parts were scanned one at a time.
    pub gave_up: bool,
    /// Size of the group's cache after the scan, as the budget counts it.
    pub cache_bytes: usize,
}

/// A request's scan over a [`ScanSet`].
pub struct Scanner<'s> {
    set: &'s ScanSet,
    caches: Vec<Option<GroupCache>>,
}

impl Scanner<'_> {
    /// Does any rule match `value`?
    pub fn is_match(&mut self, value: &str) -> bool {
        let input = Input::new(value).earliest(true);
        self.set.groups.iter().zip(&mut self.caches).any(|(group, cache)| {
            let cache = cache.get_or_insert_with(|| GroupCache::new(group));
            cache.is_match(group, &input, self.set.budget)
        })
    }

    /// Set `matched[rule]` for every rule that matches `value`; the others keep their value.
    pub fn matches(&mut self, value: &str, matched: &mut [bool]) {
        for (group, cache) in self.set.groups.iter().zip(&mut self.caches) {
            // Earlier values already settled every rule of this group.
            if group.parts.iter().all(|p| matched[p.rule]) {
                continue;
            }
            cache.get_or_insert_with(|| GroupCache::new(group)).matches(group, value, matched, self.set.budget);
        }
    }
}

impl GroupCache {
    fn new(group: &Group) -> Self {
        Self {
            dfa: group.dfa.as_ref().map(DFA::create_cache),
            hits: PatternSet::new(group.parts.len()),
            parts: Vec::new(),
            cleared: false,
        }
    }

    fn is_match(&mut self, group: &Group, input: &Input<'_>, budget: usize) -> bool {
        if let (Some(dfa), Some(c)) = (&group.dfa, &mut self.dfa) {
            let found = dfa.try_search_fwd(c, input);
            self.after_scan(found.as_ref().err());
            if let Ok(found) = found {
                return found.is_some();
            }
        }
        (0..group.parts.len()).any(|i| self.part_matches(group, i, input, budget))
    }

    fn matches(&mut self, group: &Group, value: &str, matched: &mut [bool], budget: usize) {
        let input = Input::new(value);
        self.hits.clear();
        let mut finished = false;
        if let (Some(dfa), Some(c)) = (&group.dfa, &mut self.dfa) {
            // Most values match nothing in most groups, and the plain search is the faster loop:
            // ask it first, and look for every rule only when there is one to find.
            let scan = match dfa.try_search_fwd(c, &input.clone().earliest(true)) {
                Ok(None) => Ok(()),
                Ok(Some(m)) if group.parts.len() == 1 => {
                    self.hits.insert(m.pattern());
                    Ok(())
                }
                Ok(Some(_)) => dfa.try_which_overlapping_matches(c, &input, &mut self.hits),
                Err(e) => Err(e),
            };
            self.after_scan(scan.as_ref().err());
            finished = scan.is_ok();
        }
        // Also after a failed scan: what it found up to that point is a match.
        for p in self.hits.iter() {
            matched[group.parts[p.as_usize()].rule] = true;
        }
        if !finished {
            for (i, part) in group.parts.iter().enumerate() {
                if !matched[part.rule] && self.part_matches(group, i, &input, budget) {
                    matched[part.rule] = true;
                }
            }
        }
    }

    fn after_scan(&mut self, error: Option<&MatchError>) {
        self.cleared |= self.dfa.as_ref().is_some_and(|c| c.clear_count() > 0);
        // A quit byte, the other error, leaves the cache sound for the next value.
        if error.is_some_and(|e| matches!(e.kind(), MatchErrorKind::GaveUp { .. })) {
            self.dfa = None;
        }
    }

    fn part_matches(&mut self, group: &Group, i: usize, input: &Input<'_>, budget: usize) -> bool {
        let re = group.parts[i].alone(budget);
        self.parts.resize_with(group.parts.len(), || None);
        let cache = self.parts[i].get_or_insert_with(|| re.create_cache());
        re.search_half_with(cache, &input.clone().earliest(true)).is_some()
    }

    /// Can this state serve another request as if this one had not happened?
    fn keep(&mut self) -> bool {
        self.parts = Vec::new();
        !self.cleared && self.dfa.as_ref().is_none_or(|c| c.memory_usage() <= RETAIN_BYTES)
    }
}

impl Drop for Scanner<'_> {
    fn drop(&mut self) {
        // A panic may have left a cache half-written.
        if std::thread::panicking() {
            return;
        }
        let mut caches = std::mem::take(&mut self.caches);
        for cache in &mut caches {
            if cache.as_mut().is_some_and(|c| !c.keep()) {
                *cache = None;
            }
        }
        self.set.idle.lock().unwrap_or_else(PoisonError::into_inner).push(caches);
    }
}

/// The group of every part of every rule of one set: `(rule id, [group of part 0, of part 1, ...])`.
pub type Table = &'static [(&'static str, &'static [u8])];
