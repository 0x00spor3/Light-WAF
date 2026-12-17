// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The framing marker of the multipart fallback text, and the scrub that keeps it the
//! normalizer's own (FIX-CANON R1, ARCHITECTURE.md §6).
//!
//! The fallback text (`body::fallback_text`) writes [`FALLBACK_MARKER`] where a line break
//! (or NUL, or a cut-out upload) of the malformed framing was. Rules read it as "start / end
//! of a value" and the `xss-event-handler` attribute walk stops at it. U+FFFD keeps one
//! meaning only: a character the input really had (an invalid byte), which a browser or a
//! backend reads as a character.
//!
//! An attacker who could write the marker could stop that walk in front of a handler, so
//! the inspected text never holds a U+FFFE the normalizer did not write. U+FFFE is a
//! noncharacter: no legitimate text needs it, and every rule treats U+FFFD the same way
//! everywhere else, so mapping it to U+FFFD changes nothing but the marker's meaning.
//!
//! Where U+FFFE is turned into U+FFFD, and why there and not in one pass at the end: the
//! fallback text, which carries real markers, is itself percent / entity / base64 decoded,
//! partly at inspection time (`canonicalize_multipart_field` from `body_str_values`), so a
//! final pass would erase the markers too. Instead nothing may PRODUCE a U+FFFE:
//! - the raw request (path, query, header values, body bytes), once, at the start of
//!   `Normalizer::normalize`, before any marker exists;
//! - every decoder that can create a new character from other characters: percent decoding
//!   (only the bytes an escape produced, so a marker in its input survives), numeric HTML
//!   entities, base64, JSON string escapes (`\uFFFE`), and the NUL removal of
//!   `raw_body_text` (it can join `EF 00 BF 00 BE`).
//!
//! Transforms that only delete or replace whole characters (NFKC, the mid-token strips,
//! the overlong collapse, which emits ASCII) cannot create one. The permanent guard is
//! `waf-corpus/tests/fallback_marker_scrub.rs`: every surface, every encoding.

use std::borrow::Cow;

/// The framing marker of the multipart fallback text. A noncharacter: never a word character
/// (Unicode or ASCII `\w`), never whitespace, and `[\x{FFFD}\x{FFFE}]` is one byte range
/// (`EF BF [BD-BE]`), the cheapest pair for the rules that accept both.
pub const FALLBACK_MARKER: char = '\u{FFFE}';

/// [`FALLBACK_MARKER`] as UTF-8.
pub const FALLBACK_MARKER_UTF8: &[u8] = "\u{FFFE}".as_bytes();

const REPLACEMENT_UTF8: &[u8] = "\u{FFFD}".as_bytes();

/// `s` with every U+FFFE turned into U+FFFD (borrowed when there is none).
pub fn scrub_str(s: &str) -> Cow<'_, str> {
    if s.contains(FALLBACK_MARKER) {
        Cow::Owned(s.replace(FALLBACK_MARKER, "\u{FFFD}"))
    } else {
        Cow::Borrowed(s)
    }
}

/// [`scrub_str`] on an owned string, in place when there is nothing to do.
pub fn scrub_string(s: String) -> String {
    match scrub_str(&s) {
        Cow::Borrowed(_) => s,
        Cow::Owned(o) => o,
    }
}

/// `bytes` with every UTF-8 U+FFFE (`EF BF BE`) turned into U+FFFD (`EF BF BD`), same
/// length (borrowed when there is none).
pub fn scrub_bytes(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !contains_marker(bytes) {
        return Cow::Borrowed(bytes);
    }
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i + 3 <= out.len() {
        if out[i..i + 3] == *FALLBACK_MARKER_UTF8 {
            out[i..i + 3].copy_from_slice(REPLACEMENT_UTF8);
            i += 3;
        } else {
            i += 1;
        }
    }
    Cow::Owned(out)
}

/// Does `bytes` hold a UTF-8 U+FFFE?
pub fn contains_marker(bytes: &[u8]) -> bool {
    // `BE` is the rare last byte (ASCII text never has it), so search for it first.
    let mut from = 0;
    while let Some(r) = bytes[from..].iter().position(|&b| b == 0xBE) {
        let at = from + r;
        if at >= 2 && bytes[at - 2..=at] == *FALLBACK_MARKER_UTF8 {
            return true;
        }
        from = at + 1;
    }
    false
}
