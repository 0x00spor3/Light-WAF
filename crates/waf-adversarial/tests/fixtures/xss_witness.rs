// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! SYNTHETIC fixture for the XSS witness test (PR-6b): not a historical rule. A version of
//! `xss-event-handler` that only sees `onerror` after WHITESPACE, so the X4 `/` separator
//! (which the real rule and the browser both accept) evades it — an evasion the witness
//! (`html_target::demutate`, which turns a `/` between attributes back into a space)
//! undoes. The payload carries the evaded handler AND an unlisted one: shrinking could keep
//! either, and only the witness says the bypass is the evaded `onerror`, not the other.

#![allow(dead_code)]

/// `xss-event-handler` restricted to a whitespace-preceded `onerror=`.
pub const WITNESS_RULE: &str = r"(?i)\sonerror\s*=";

/// The hit: an unlisted handler, then a valueless filler, a `/` and the evaded handler.
pub const WITNESS_PAYLOAD: &str = "<img onfocusin=print() x/onerror=print()>";
