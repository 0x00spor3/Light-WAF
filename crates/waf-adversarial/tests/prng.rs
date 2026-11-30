// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Fixed vectors for the internal PRNG and the stream derivation. A change here breaks
//! the replay of every recorded finding: it must be deliberate.
//!
//! Provenance of the expected values: an independent Python port of the reference C code
//! (<https://prng.di.unimi.it/> `splitmix64.c`, `xoshiro256starstar.c`) and of `derive`,
//! written and run separately (not committed). The port was itself checked against the
//! published SplitMix64 vector for seed 1234567 and the published FNV-1a 64 vectors.

use waf_adversarial::prng::{derive, fnv1a64, stream, SplitMix64, Xoshiro256StarStar};

#[test]
fn splitmix64_published_vector() {
    // Seed 1234567: the widely published SplitMix64 test vector.
    let mut sm = SplitMix64::new(1_234_567);
    let got: Vec<u64> = (0..5).map(|_| sm.next_u64()).collect();
    assert_eq!(
        got,
        [6457827717110365317, 3203168211198807973, 9817491932198370423, 4593380528125082431, 16408922859458223821]
    );
}

#[test]
fn xoshiro256starstar_fixed_streams() {
    let vectors: [(u64, [u64; 6]); 4] = [
        (0, [0x99ec5f36cb75f2b4, 0xbf6e1f784956452a, 0x1a5f849d4933e6e0, 0x6aa594f1262d2d2c, 0xbba5ad4a1f842e59, 0xffef8375d9ebcaca]),
        (1, [0xb3f2af6d0fc710c5, 0x853b559647364cea, 0x92f89756082a4514, 0x642e1c7bc266a3a7, 0xb27a48e29a233673, 0x24c123126ffda722]),
        (42, [0x15780b2e0c2ec716, 0x6104d9866d113a7e, 0xae17533239e499a1, 0xecb8ad4703b360a1, 0xfde6dc7fe2ec5e64, 0xc50da53101795238]),
        (0xdeadbeefcafebabe, [0x2299b3421aa78b66, 0x9af6550483e02887, 0xda059cb5eec5c979, 0xcf86bd29360fff98, 0x5cc883c940089820, 0xb00610aced04900f]),
    ];
    for (seed, want) in vectors {
        let mut rng = Xoshiro256StarStar::seed_from_u64(seed);
        let got: Vec<u64> = (0..6).map(|_| rng.next_u64()).collect();
        assert_eq!(got, want, "seed {seed:#x}");
    }
}

#[test]
fn fnv1a64_published_vectors() {
    assert_eq!(fnv1a64(b""), 0xcbf29ce484222325);
    assert_eq!(fnv1a64(b"a"), 0xaf63dc4c8601ec8c);
    assert_eq!(fnv1a64(b"foobar"), 0x85944171f73967e8);
}

#[test]
fn derive_fixed_values() {
    assert_eq!(derive(0, "sqli-union-basic", 1), 0xe2e6909d2f58e26d);
    assert_eq!(derive(0, "sqli-union-basic", 2), 0x1ea450d6e5c2bd53);
    assert_eq!(derive(1, "sqli-union-basic", 1), 0x77a3075733a4bc4b);
    assert_eq!(derive(20261130, "corpus:sqli-union-select-query", 3), 0x4f8698df3496b03d);
    assert_eq!(derive(0, "", 1), 0xa640edaaab7b80ac);
    // `stream` is xoshiro seeded with `derive`.
    assert_eq!(stream(0, "sqli-union-basic", 1), Xoshiro256StarStar::seed_from_u64(0xe2e6909d2f58e26d));
}

#[test]
fn below_is_in_range_and_deterministic() {
    let mut a = Xoshiro256StarStar::seed_from_u64(7);
    let mut b = Xoshiro256StarStar::seed_from_u64(7);
    for bound in [1u64, 2, 3, 7, 10, 1 << 40, u64::MAX] {
        for _ in 0..100 {
            let x = a.below(bound);
            assert!(x < bound);
            assert_eq!(x, b.below(bound));
        }
    }
}
