// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Hostile inputs for the lazy DFA, GENERATED from the rules themselves (FIX-DOS-PRODUCT).
//!
//! A hand-written near miss only exercises the rule it was written for. The expensive values
//! are the ones that keep many rules half-matched at once, so the generator reads the parsed
//! patterns, collects their literals and small classes (words, punctuation, filler) and mixes
//! them at random: per rule family, all families together, per large rule, and as small random
//! subsets. A new rule therefore brings its own hostile inputs. Every input is deterministic
//! (fixed seeds).

// Shared by several test targets: each uses a part of it.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use regex_syntax::hir::{Class, Hir, HirKind};

/// A `(rule id, pattern)` table.
pub type Rules = Vec<(String, String)>;

/// Classes larger than this are represented by a few filler characters instead of their members.
const SMALL_CLASS: usize = 16;

/// What a set of patterns is made of.
#[derive(Default, Clone)]
pub struct Tokens {
    words: BTreeSet<String>,
    punct: BTreeSet<String>,
    filler: BTreeSet<String>,
}

impl Tokens {
    fn add(&mut self, other: &Tokens) {
        self.words.extend(other.words.iter().cloned());
        self.punct.extend(other.punct.iter().cloned());
        self.filler.extend(other.filler.iter().cloned());
    }

    /// Close the literal run being collected.
    fn flush(&mut self, run: &mut String) {
        if run.is_empty() {
            return;
        }
        let token = std::mem::take(run);
        if token.chars().any(char::is_alphanumeric) {
            self.words.insert(token);
        } else {
            self.punct.insert(token);
        }
    }
}

/// The members of a class of at most [`SMALL_CLASS`] characters.
fn members(class: &Class) -> Option<Vec<char>> {
    let ranges: Vec<(u32, u32)> = match class {
        Class::Unicode(c) => c.ranges().iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
        Class::Bytes(c) => c.ranges().iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
    };
    let size: u32 = ranges.iter().map(|(a, b)| b - a + 1).sum();
    (size as usize <= SMALL_CLASS).then(|| ranges.iter().flat_map(|(a, b)| *a..=*b).filter_map(char::from_u32).collect())
}

fn class_contains(class: &Class, ch: char) -> bool {
    match class {
        Class::Unicode(c) => c.ranges().iter().any(|r| r.start() <= ch && ch <= r.end()),
        Class::Bytes(c) => c.ranges().iter().any(|r| r.start() as u32 <= ch as u32 && ch as u32 <= r.end() as u32),
    }
}

/// The letter of a class that only holds the cases of one letter (what `(?i)` makes of it).
fn one_letter(class: &Class) -> Option<char> {
    let members = members(class)?;
    let letter = *members.iter().find(|c| c.is_ascii_lowercase())?;
    let same = |c: &char| c.to_lowercase().next() == Some(letter) || matches!(*c, '\u{17F}' | '\u{212A}');
    members.iter().all(same).then_some(letter)
}

fn collect(hir: &Hir, run: &mut String, out: &mut Tokens) {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => run.push_str(&String::from_utf8_lossy(&l.0)),
        HirKind::Class(class) => {
            if let Some(letter) = one_letter(class) {
                run.push(letter);
                return;
            }
            out.flush(run);
            match members(class) {
                Some(chars) => {
                    for c in chars {
                        let punct = c.is_ascii_punctuation();
                        if punct { &mut out.punct } else { &mut out.filler }.insert(c.to_string());
                    }
                }
                None => {
                    for c in ['a', '1', ' ', '_', '.', 'z'].into_iter().filter(|c| class_contains(class, *c)) {
                        out.filler.insert(c.to_string());
                    }
                }
            }
        }
        HirKind::Repetition(r) => {
            out.flush(run);
            let mut inner = String::new();
            collect(&r.sub, &mut inner, out);
            out.flush(&mut inner);
        }
        HirKind::Capture(c) => collect(&c.sub, run, out),
        HirKind::Concat(subs) => subs.iter().for_each(|s| collect(s, run, out)),
        HirKind::Alternation(subs) => {
            // The parser factors common prefixes out: put a short one back on every branch.
            let prefix = std::mem::take(run);
            out.flush(&mut prefix.clone());
            for s in subs {
                let mut branch = if prefix.len() <= 12 { prefix.clone() } else { String::new() };
                collect(s, &mut branch, out);
                out.flush(&mut branch);
            }
        }
    }
}

pub fn tokens(patterns: impl IntoIterator<Item = impl AsRef<str>>) -> Tokens {
    let mut out = Tokens::default();
    for p in patterns {
        let hir = regex_syntax::parse(p.as_ref()).expect("pattern parses");
        let mut run = String::new();
        collect(&hir, &mut run, &mut out);
        out.flush(&mut run);
    }
    out
}

/// xorshift64, the generator of the other cache-churning inputs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 11) % n as u64) as usize
    }

    fn pick<'a>(&mut self, of: &'a BTreeSet<String>) -> Option<&'a String> {
        if of.is_empty() { None } else { of.iter().nth(self.below(of.len())) }
    }
}

/// Weights of punctuation, words, filler and spaces in a mix.
type Weights = [usize; 4];
const PUNCT_HEAVY: Weights = [8, 3, 3, 2];
const WORD_HEAVY: Weights = [3, 8, 3, 2];
const EVEN: Weights = [5, 5, 3, 3];

/// `len` bytes of tokens drawn at random; half of the words are padded with spaces.
fn mix(t: &Tokens, weights: Weights, seed: u64, len: usize) -> String {
    let kinds: [Vec<&String>; 3] = [t.punct.iter().collect(), t.words.iter().collect(), t.filler.iter().collect()];
    let mut rng = Rng(seed);
    let mut s = String::with_capacity(len + 64);
    while s.len() < len {
        let (mut k, mut kind) = (rng.below(weights.iter().sum()), 0);
        while k >= weights[kind] {
            k -= weights[kind];
            kind += 1;
        }
        if kind == 3 || kinds[kind].is_empty() {
            s.push(' ');
            continue;
        }
        let token = kinds[kind][rng.below(kinds[kind].len())];
        let padded = kind == 1 && rng.below(2) == 0;
        if padded {
            s.push(' ');
        }
        s.push_str(token);
        if padded {
            s.push(' ');
        }
    }
    let end = (0..=len).rev().find(|i| s.is_char_boundary(*i)).unwrap_or(0);
    s.truncate(end);
    s
}

fn seed(n: u64) -> u64 {
    0x9E37_79B9_7F4A_7C15u64.wrapping_mul(n)
}

/// One input, with the name a failing test prints. The text is made on demand ([`Input::hay`]):
/// in a debug build that costs as much as scanning it, so the tests do it on every core.
pub struct Input {
    pub mix: String,
    tokens: Arc<Tokens>,
    weights: Weights,
    seed: u64,
    len: usize,
}

impl Input {
    pub fn hay(&self) -> String {
        mix(&self.tokens, self.weights, self.seed, self.len)
    }
}

/// `n` inputs over small random subsets of the tokens, mostly punctuation and quotes: few
/// distinct tokens repeat more states per byte than the whole vocabulary does.
fn subsets(label: &str, all: &Tokens, n: u64, len: usize) -> Vec<Input> {
    (1..=n)
        .map(|i| {
            let mut rng = Rng(0xD1B5_4A32_D192_ED03u64.wrapping_mul(i));
            for _ in 0..5 {
                rng.next();
            }
            let mut t = Tokens::default();
            for _ in 0..3 + rng.below(10) {
                t.punct.extend(rng.pick(&all.punct).cloned());
            }
            for _ in 0..1 + rng.below(10) {
                t.words.extend(rng.pick(&all.words).cloned());
            }
            for _ in 0..1 + rng.below(3) {
                t.filler.extend(rng.pick(&all.filler).cloned());
            }
            for quote in ["'", "\""] {
                if rng.below(2) == 0 {
                    t.punct.insert(quote.into());
                }
            }
            let weights = [PUNCT_HEAVY, EVEN][rng.below(2)];
            Input { mix: format!("{label}/subset/{i}"), tokens: t.into(), weights, seed: i, len }
        })
        .collect()
}

/// How much of the battery to run.
#[derive(Clone, Copy)]
pub struct Size {
    /// Weightings per family: 1 (punctuation) to 3 (also words, even).
    pub weightings: usize,
    /// Random subsets of the whole vocabulary.
    pub subsets: u64,
    /// Random subsets of each focus (rules sharing their first two name parts, several patterns
    /// or a large one: the rules that are a product on their own).
    pub focus_subsets: u64,
    pub len: usize,
}

/// Rules whose own pattern is long enough to be a product by itself.
const LARGE_PATTERN: usize = 400;

/// The generated inputs of a set: every family and ALL, then random subsets of the whole
/// vocabulary and of each large rule.
pub fn battery(rules: &[(String, String)], size: Size) -> Vec<Input> {
    let mut families: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    for (id, p) in rules {
        families.entry(id.split('-').next().unwrap()).or_default().push(p);
    }
    let mut mixes: Vec<(String, Tokens)> = families.iter().map(|(f, p)| (f.to_string(), tokens(p))).collect();
    let mut all = Tokens::default();
    mixes.iter().for_each(|(_, t)| all.add(t));
    if mixes.len() > 1 {
        mixes.push(("ALL".into(), all.clone()));
    }
    let mut out = Vec::new();
    for (name, t) in mixes {
        let t = Arc::new(t);
        let weightings = [("punct", PUNCT_HEAVY), ("words", WORD_HEAVY), ("even", EVEN)];
        for (w, weights) in weightings.into_iter().take(size.weightings) {
            out.push(Input { mix: format!("{name}/{w}"), tokens: t.clone(), weights, seed: seed(1), len: size.len });
        }
    }
    out.extend(subsets("ALL", &all, size.subsets, size.len));
    for (id, p) in rules.iter().filter(|(_, p)| p.len() >= LARGE_PATTERN) {
        out.extend(subsets(id, &tokens([p]), size.focus_subsets, size.len));
    }
    out
}
