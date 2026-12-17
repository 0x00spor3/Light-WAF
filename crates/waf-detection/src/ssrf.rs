// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

use regex::RegexSet;
use tracing::warn;
use waf_core::{Config, Decision, Phase, RequestContext, ScoreItem, Severity, WafModule};

use crate::{all_matches, body_str_values, Rule};

// ── rules ─────────────────────────────────────────────────────────────────────
//
// Scope (non-overlapping with RFI/LFI to avoid double-counting): SSRF detects
// the TARGET the server is being pushed to reach — cloud-metadata endpoints,
// loopback, private/obfuscated IPs, and SSRF-specific schemes (gopher/dict/…).
// The generic schemes `http(s)://`/`ftp://` stay with RFI; `file://`/`php://`
// stay with LFI. So `http://169.254.169.254/` legitimately scores from BOTH
// RFI (rfi-remote-url, weak) and SSRF (cloud-metadata, strong): different
// signals, not redundant.
//
// DECLARED intra-module overlap: 169.254.169.254 matches `ssrf-cloud-metadata`
// (Critical) AND `ssrf-private-ip` link-local (Notice, PL3) → additive 5+2 at
// PL3. Intentional defense-in-depth, kept explicit (see test).
//
// Known gaps (documented in ARCHITECTURE §8):
//   - decimal/hex/octal obfuscation below covers only 127.0.0.1, not the
//     metadata IP (169.254.169.254 decimal = 2852039166);
//   - IPv6 coverage: bracketed loopback (`[::1]`, expanded `[0:0:…:1]`, partial
//     `[0::1]` — E-3a) and fd00:ec2::254 metadata; still no fc00::/7 or fe80::.

// ── host-name lookup copy (FIX-CANON R2) ────────────────────────────────────────

/// Is `c` deleted from a host name by some real resolver? The union of RFC 3454 B.1
/// ("mapped to nothing", IDNA2003 nameprep: Python's `idna` codec and `socket.getaddrinfo`,
/// `java.net.IDN`) and the UTS #46 "ignored" set (WHATWG URL, i.e. browsers and Node
/// `fetch`, .NET `HttpClient`, Rust `url`, Go `net/http`, curl). ZWJ / ZWNJ are UTS #46
/// deviations: deleted by transitional processing and IDNA2003 (Windows `IdnToAscii`,
/// hence Windows curl). Verified by hand against a local listener: FIX-CANON.md §0.2.
fn host_deleted(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' | '\u{034F}' | '\u{1806}' | '\u{180B}'..='\u{180D}' | '\u{180F}' | '\u{200B}'..='\u{200D}'
            | '\u{2060}' | '\u{2064}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// The UTS #46 "mapped" entries whose result is ASCII host text (`[a-z0-9.-]`) and that
/// NFKC + case folding do not already give (the `(?i)` rules read the NFKC surface). From the
/// table, exactly three, each applied by a real client (Node `new URL` verified by hand):
/// the ideographic full stops are label separators (`127` + U+3002 + `0` + … is
/// `127.0.0.1`), and U+1E9E is `ss` (no SSRF rule holds `ss` today; kept for the next one).
fn host_mapped(c: char) -> Option<&'static str> {
    match c {
        '\u{3002}' | '\u{FF61}' => Some("."),
        '\u{1E9E}' => Some("ss"),
        _ => None,
    }
}

/// Does `s` hold a character [`host_lookup_copy`] deletes or maps? Every prefilter miss and
/// every ssrf inspection asks, so it looks at bytes. ASCII is one `is_ascii` (SIMD). Otherwise
/// only the (lead, second) UTF-8 byte pairs those characters start with are decoded: `C2 AD`,
/// `CD 8F`, `E1 A0` / `E1 BA`, `E2 80` / `E2 81`, `E3 80`, `EF B8` / `EF BB` / `EF BD`,
/// `F0 9B`, `F3 A0`. Latin-1 letters (`C3`), U+FFFD (`EF BF`), Arabic, Cyrillic and most CJK
/// text are skipped without decoding. `ssrf_canon_r2_*` tests every character of the set.
fn has_lookup_char(s: &str) -> bool {
    if s.is_ascii() {
        return false;
    }
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(p) = b[i..].iter().position(|&x| matches!(x, 0xC2 | 0xCD | 0xE1 | 0xE2 | 0xE3 | 0xEF | 0xF0 | 0xF3)) {
        let at = i + p;
        let pair = matches!(
            (b[at], b.get(at + 1).copied().unwrap_or(0)),
            (0xC2, 0xAD) | (0xCD, 0x8F) | (0xE1, 0xA0 | 0xBA) | (0xE2, 0x80 | 0x81) | (0xE3, 0x80)
                | (0xEF, 0xB8 | 0xBB | 0xBD) | (0xF0, 0x9B) | (0xF3, 0xA0)
        );
        // A lead byte (>= 0xC2) is never a continuation byte: `at` is a char boundary.
        if pair && s[at..].chars().next().is_some_and(|c| host_deleted(c) || host_mapped(c).is_some()) {
            return true;
        }
        i = at + 1;
    }
    false
}

/// The value as a host-name lookup would read it: the characters some resolver deletes
/// removed, the label separators mapped to `.`. `None` when nothing changes (always for
/// ASCII, which costs one `is_ascii`).
///
/// FIX-CANON R2, a §13 regression (finding classified EXPLOITABLE: `local` + ZWJ + `host`
/// and `127.0.0` + SHY + `.1` reach loopback through real HTTP clients). Module-local and
/// scanned ALONGSIDE the original, never instead of it, like the SQL comment collapse: the
/// SSRF rules are the only ones that read a host name, and elsewhere the deletion would close
/// nothing (a JS identifier or an HTML attribute name with ZWJ is another name), so it would
/// only add false-positive surface (ZWNJ in Persian, ZWJ in emoji, SHY in German). The
/// prefilter tests the same copy (`ContentPrefilter::main_hit`).
pub(crate) fn host_lookup_copy(s: &str) -> Option<String> {
    if !has_lookup_char(s) {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if host_deleted(c) {
            continue;
        }
        match host_mapped(c) {
            Some(m) => out.push_str(m),
            None => out.push(c),
        }
    }
    Some(out)
}

pub static SSRF_RULES: &[Rule] = &[
    Rule {
        id: "ssrf-cloud-metadata",
        // Cloud instance-metadata endpoints (AWS/GCP/Azure/Alibaba).
        pattern: r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "ssrf-dangerous-scheme",
        // SSRF-specific URL schemes (NOT http/https/ftp/file — those are RFI/LFI).
        pattern: r"(?i)(?:gopher|dict|ldap|tftp|sftp|redis|jar|netdoc)://",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "ssrf-loopback",
        // Loopback hosts. The `127.1` short form is anchored to a host boundary
        // (start, `/` or `@`) so it does not match valid IPs ending in `.127.1`
        // such as 192.168.127.1.
        //
        // E-3a: the bracketed IPv6 loopback `[::1]` is a DEDICATED alternative anchored to
        // the literal `[`/`]` — the old `\[::1\]` sat inside `\b(?:…)\b` and was DEAD CODE
        // (`[`/`]` are non-word chars, so those `\b` boundaries can never match). The
        // `\[(?:0{1,4}:|:){1,7}0{0,3}1\]` shape covers `[::1]`, the fully expanded
        // `[0:0:0:0:0:0:0:1]`, and partial forms (`[0::1]`), while a public IPv6
        // (`[2001:db8::1]`) is rejected — the bracket body must be all zeros/colons ending
        // in `1`.
        pattern: r"(?i)(?:(?-u:\b)(?:127\.0\.0\.1|0\.0\.0\.0|localhost)(?-u:\b)|\[(?:0{1,4}:|:){1,7}0{0,3}1\]|(?:[/@]|\A)127\.1(?:[:/]|\z))",
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "ssrf-ip-obfuscation",
        // Decimal / hex / octal encodings of 127.0.0.1.
        pattern: r"(?i)(?:0x7f[0-9a-f]{6}|(?-u:\b)2130706433(?-u:\b)|(?-u:\b)017[0-7]\.0\.0\.0?1)",
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "ssrf-private-ip",
        // RFC1918 private ranges + link-local. Noisy (legit internal refs,
        // version-like strings), hence Notice/PL3.
        //
        // The end of the last octet is `(?:$|[^a-z_\d])`, not a word boundary (FIX-NONASCII,
        // ARCHITECTURE §7). `\d` is Unicode, so the octet may end in a non-ASCII digit
        // (`10.0.0.١`, read as `1` by JVMs before `jdk.net.allowAmbiguousIPAddressLiterals`):
        // `(?-u:\b)` would lose it, and a Unicode `\b` makes the lazy DFA give up on non-ASCII
        // text. The class also ends the octet at a ZWJ / CGJ / variation selector, which
        // IDNA2003 nameprep deletes (`10.0.0.1` + U+200D resolves as `10.0.0.1`).
        // The class CONSUMES one character: valid only while every consumer of the rule
        // uses set membership (`matches` / `is_match`), never a match span.
        pattern: r"(?i)(?-u:\b)(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})(?:$|[^a-z_\d])",
        severity: Severity::Notice,
        paranoia: 3,
    },
];

// ── module ────────────────────────────────────────────────────────────────────

#[derive(Default)]
pub struct SsrfModule {
    rule_set: Option<RegexSet>,
    /// Rules active at the configured paranoia level, index-aligned with `rule_set`.
    active_rules: Vec<&'static Rule>,
}

impl SsrfModule {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WafModule for SsrfModule {
    fn id(&self) -> &str {
        "ssrf"
    }

    fn phase(&self) -> Phase {
        Phase::Body
    }

    fn init(&mut self, cfg: &Config) {
        let pl = cfg.waf.paranoia_level;
        self.active_rules = SSRF_RULES.iter().filter(|r| r.paranoia <= pl).collect();
        self.rule_set = Some(
            RegexSet::new(self.active_rules.iter().map(|r| r.pattern))
                .expect("SSRF rule compilation failed — check patterns at startup"),
        );
    }

    fn inspect(&self, ctx: &RequestContext) -> Decision {
        let Some(rule_set) = &self.rule_set else {
            return Decision::Allow;
        };

        let body_vals = body_str_values(&ctx.normalized.body);
        let values = || {
            let query = ctx.normalized.query_params.iter().map(|(_, v)| v.as_str());
            let cookies = ctx.normalized.cookies.iter().map(|(_, v)| v.as_str());
            let body = body_vals.iter().map(String::as_str);
            let derived = ctx.normalized.derived_decoded.iter().map(String::as_str);
            query.chain(cookies).chain(body).chain(derived)
        };
        // FIX-CANON R2: each value also as a host-name lookup reads it (no allocation when no
        // value holds one of its characters, always for ASCII).
        let lookup: Vec<String> = values().filter_map(host_lookup_copy).collect();

        let matched = all_matches(rule_set, values().chain(lookup.iter().map(String::as_str)));
        if matched.is_empty() {
            return Decision::Allow;
        }

        let items: Vec<ScoreItem> = matched
            .iter()
            .map(|&idx| {
                let rule = self.active_rules[idx];
                warn!(
                    request_id = %ctx.request_id,
                    rule_id = %rule.id,
                    severity = ?rule.severity,
                    "ssrf detection"
                );
                ScoreItem {
                    rule_id: rule.id.to_string(),
                    severity: rule.severity,
                }
            })
            .collect();

        Decision::Scores(items)
    }
}

#[cfg(test)]
mod lookup_tests {
    use super::*;

    /// The byte-level presence check agrees with the character-level definition on every code
    /// point, alone and between ASCII letters (FIX-CANON R2).
    #[test]
    fn has_lookup_char_matches_the_definition_on_every_code_point() {
        for cp in 0x80..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else { continue };
            let want = host_deleted(c) || host_mapped(c).is_some();
            assert_eq!(has_lookup_char(&format!("a{c}b")), want, "U+{cp:04X}");
        }
    }
}
