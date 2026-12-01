// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Internal PRNG (plan §2.6): xoshiro256** seeded through SplitMix64, plus the
//! per-stream seed derivation. No external RNG: `rand`'s `StdRng` does not promise a
//! stable stream across versions, while a finding must replay from its seed forever.
//!
//! Algorithms: Blackman & Vigna, reference C code at <https://prng.di.unimi.it/>
//! (`xoshiro256starstar.c`, `splitmix64.c`); FNV-1a 64 (Fowler–Noll–Vo). Everything is
//! explicit `u64` wrapping arithmetic on explicit bytes — no `std::hash::DefaultHasher` /
//! `RandomState`, whose output is not stable across Rust versions — so the streams are
//! identical on every platform and toolchain. Fixed vectors in `tests/prng.rs`.

const GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// The SplitMix64 output function (finalizer): a bijective 64-bit mixer.
pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// SplitMix64: used only to expand one `u64` seed into the xoshiro state.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(GOLDEN_GAMMA);
        mix64(self.state)
    }
}

/// xoshiro256** 1.0: 256-bit state, period 2^256 − 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xoshiro256StarStar {
    s: [u64; 4],
}

impl Xoshiro256StarStar {
    /// Seed from one `u64` via SplitMix64, as the reference recommends (never all-zero).
    pub fn seed_from_u64(seed: u64) -> Self {
        let mut sm = SplitMix64::new(seed);
        Self { s: [sm.next_u64(), sm.next_u64(), sm.next_u64(), sm.next_u64()] }
    }

    /// The full internal state (recorded in findings so one mutation step replays).
    pub fn state(&self) -> [u64; 4] {
        self.s
    }

    /// Resume from a state returned by [`Xoshiro256StarStar::state`]. `None` for the
    /// all-zero state, which is a fixed point of the generator (never produced by it).
    pub fn from_state(s: [u64; 4]) -> Option<Self> {
        (s != [0; 4]).then_some(Self { s })
    }

    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.s;
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }

    /// Uniform in `0..bound` without modulo bias (rejection on the biased tail).
    ///
    /// # Panics
    /// When `bound == 0`.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "below(0): empty range");
        // Values >= `zone` would make some residues one more likely than others.
        let zone = u64::MAX - (u64::MAX % bound + 1) % bound;
        loop {
            let x = self.next_u64();
            if x <= zone {
                return x % bound;
            }
        }
    }
}

/// FNV-1a 64-bit over `bytes`.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The seed of one independent stream: `(master_seed, seed_id, pl)` → `u64`.
/// Deterministic and stable across Rust versions and platforms (explicit mixing of
/// explicit bytes: FNV-1a over the UTF-8 of `seed_id`, SplitMix64's mixer to chain), so
/// a run is reproducible from the master seed alone and every seed × PL gets its own
/// stream regardless of scheduling order.
pub fn derive(master_seed: u64, seed_id: &str, pl: u8) -> u64 {
    let h = mix64(master_seed.wrapping_add(GOLDEN_GAMMA));
    let h = mix64(h ^ fnv1a64(seed_id.as_bytes()));
    mix64(h ^ u64::from(pl).wrapping_mul(GOLDEN_GAMMA))
}

/// The xoshiro stream for `(master_seed, seed_id, pl)`.
pub fn stream(master_seed: u64, seed_id: &str, pl: u8) -> Xoshiro256StarStar {
    Xoshiro256StarStar::seed_from_u64(derive(master_seed, seed_id, pl))
}
