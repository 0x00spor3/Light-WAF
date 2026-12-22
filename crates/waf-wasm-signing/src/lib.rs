// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Signed WASM plugins for [Light WAF](https://github.com/0x00spor3/Light-WAF).
//!
//! The core's Proxy-Wasm runtime (`waf-wasm`) loads unsigned plugins. This crate adds a trust gate:
//! [`verify_signature`] checks a detached **minisign** signature (Ed25519 or post-quantum SLH-DSA) over the exact `.wasm` bytes
//! against trusted public keys, and [`load_verified_plugin`] hands those same bytes to the runtime only
//! if it verifies (no TOCTOU).
//!
//! **Fail-closed on purpose.** The core loader skips a broken unsigned plugin (a missing plugin only
//! reduces coverage). A signed plugin whose signature does not verify is indistinguishable from
//! tampering, so it is an error, never a silent skip.

use std::io::Cursor;

use minisign::{PublicKey, SignatureBox};
use waf_wasm::WasmModule;

// Re-export so the enterprise wiring builds runtime options without depending on `waf-wasm` directly.
pub use waf_wasm::WasmOptions;

/// Verify a detached minisign `signature` (the `.minisig` text) over `wasm`, accepting it if it
/// verifies against ANY of the base64 `trusted_pubkeys` (the key line of a minisign `.pub`).
/// Fail-closed: unknown key, malformed signature, or tampered bytes all return `Err`.
pub fn verify_signature(
    wasm: &[u8],
    signature: &str,
    trusted_pubkeys: &[String],
) -> Result<(), String> {
    let sig_box =
        SignatureBox::from_string(signature).map_err(|e| format!("malformed signature: {e}"))?;
    if trusted_pubkeys.is_empty() {
        return Err("no trusted_keys configured".to_string());
    }
    for key_b64 in trusted_pubkeys {
        let Ok(pk) = PublicKey::from_base64(key_b64) else {
            continue; // a malformed configured key can't be the one that trusts this plugin
        };
        if minisign::verify(&pk, &sig_box, Cursor::new(wasm), true, false, false).is_ok() {
            return Ok(());
        }
    }
    Err("signature does not verify against any trusted key".to_string())
}

/// Verify the plugin's signature and, ONLY if it verifies, delegate to the OPEN
/// `WasmModule::from_bytes`. The **same `wasm` buffer** is verified and loaded (no TOCTOU, K4). A
/// signature failure returns before the runtime ever compiles the bytes (fail-closed gate, K5).
pub fn load_verified_plugin(
    name: &str,
    wasm: &[u8],
    signature: &str,
    trusted_pubkeys: &[String],
    config: &[u8],
    opts: &WasmOptions,
) -> Result<WasmModule, String> {
    verify_signature(wasm, signature, trusted_pubkeys)?;
    let (module, _report) = WasmModule::from_bytes(name, wasm, config, opts)
        .map_err(|e| format!("verified plugin {name:?} failed to load: {e}"))?;
    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;
    use minisign::{KeyAlgorithm, KeyPair};

    /// Every algorithm the gate must accept: Ed25519 (every minisign version, the keys already
    /// deployed) and SLH-DSA (post-quantum, minisign 2, the library's default since 0.11).
    const ALGS: [KeyAlgorithm; 2] = [KeyAlgorithm::Ed25519, KeyAlgorithm::SlhDsa];

    /// Sign `data` with a fresh `alg` keypair, returning `(minisig_text, pubkey_base64)`.
    fn sign(alg: KeyAlgorithm, data: &[u8]) -> (String, String) {
        let kp = KeyPair::generate_unencrypted_keypair(alg).unwrap();
        let sig_box = minisign::sign(None, &kp.sk, Cursor::new(data), None, None).unwrap();
        let (sig, pk) = (sig_box.into_string(), kp.pk.to_base64());
        // Pin the algorithm through the same text the gate parses, so an `alg` case can never
        // silently run as the other algorithm.
        assert_eq!(SignatureBox::from_string(&sig).unwrap().algorithm(), alg);
        assert_eq!(PublicKey::from_base64(&pk).unwrap().algorithm(), alg);
        (sig, pk)
    }

    const WASM: &[u8] = b"\x00asm\x01\x00\x00\x00 pretend this is a plugin";

    #[test]
    fn valid_signature_verifies() {
        for alg in ALGS {
            let (sig, pk) = sign(alg, WASM);
            assert!(verify_signature(WASM, &sig, &[pk]).is_ok(), "{alg}");
        }
    }

    #[test]
    fn tampered_bytes_fail() {
        for alg in ALGS {
            let (sig, pk) = sign(alg, WASM);
            let mut tampered = WASM.to_vec();
            tampered[10] ^= 0xff;
            assert!(verify_signature(&tampered, &sig, &[pk]).is_err(), "{alg}");
        }
    }

    #[test]
    fn wrong_key_fails() {
        for alg in ALGS {
            let (sig, _pk) = sign(alg, WASM);
            let (_sig2, other_pk) = sign(alg, WASM); // a different keypair
            assert!(verify_signature(WASM, &sig, &[other_pk]).is_err(), "{alg}");
        }
    }

    #[test]
    fn key_of_the_other_algorithm_fails() {
        // A trusted key of one algorithm never vouches for a signature made with the other.
        let (ed_sig, ed_pk) = sign(KeyAlgorithm::Ed25519, WASM);
        let (slh_sig, slh_pk) = sign(KeyAlgorithm::SlhDsa, WASM);
        assert!(verify_signature(WASM, &ed_sig, &[slh_pk]).is_err());
        assert!(verify_signature(WASM, &slh_sig, &[ed_pk]).is_err());
    }

    #[test]
    fn malformed_signature_fails() {
        assert!(verify_signature(WASM, "not a minisig", &["x".to_string()]).is_err());
    }

    #[test]
    fn no_trusted_keys_fails() {
        for alg in ALGS {
            let (sig, _pk) = sign(alg, WASM);
            assert!(verify_signature(WASM, &sig, &[]).is_err(), "{alg}");
        }
    }

    #[test]
    fn verifies_against_any_of_several_keys() {
        // A mixed trusted set, as during a rotation from Ed25519 to SLH-DSA: an unrelated key of
        // each algorithm AND the right one, last → accepted, whichever algorithm signed.
        let (_s, other_ed) = sign(KeyAlgorithm::Ed25519, WASM);
        let (_s, other_slh) = sign(KeyAlgorithm::SlhDsa, WASM);
        for alg in ALGS {
            let (sig, pk) = sign(alg, WASM);
            let trusted = [other_ed.clone(), other_slh.clone(), pk];
            assert!(verify_signature(WASM, &sig, &trusted).is_ok(), "{alg}");
        }
    }

    fn opts() -> WasmOptions {
        WasmOptions::default()
    }

    #[test]
    fn load_gate_rejects_bad_signature_before_touching_the_runtime() {
        // A real (minimal) wasm module, but an UNTRUSTED signature → must fail at the gate.
        let wasm = wat::parse_str("(module)").unwrap();
        for alg in ALGS {
            let (sig, _pk) = sign(alg, &wasm);
            let (_s, other) = sign(alg, &wasm); // sign is fine; the key is not trusted
            match load_verified_plugin("p", &wasm, &sig, &[other], b"", &opts()) {
                Ok(_) => panic!("{alg}: an untrusted signature must not load"),
                Err(e) => assert!(e.contains("verify") || e.contains("trusted"), "{alg}: gate error, got: {e}"),
            }
        }
    }

    #[test]
    fn load_with_valid_signature_reaches_the_runtime() {
        // Same wasm, TRUSTED signature → the gate passes and control reaches `from_bytes`. Whatever
        // the runtime decides about a bare `(module)`, the error (if any) is NOT a signature error.
        let wasm = wat::parse_str("(module)").unwrap();
        for alg in ALGS {
            let (sig, pk) = sign(alg, &wasm);
            match load_verified_plugin("p", &wasm, &sig, &[pk], b"", &opts()) {
                Ok(_) => {} // loaded
                Err(e) => assert!(
                    !e.contains("verify") && !e.contains("trusted"),
                    "{alg}: must fail (if at all) at the runtime, not the gate: {e}"
                ),
            }
        }
    }
}
