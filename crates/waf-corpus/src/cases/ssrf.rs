// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! SSRF corpus cases. Field coverage: query + cookies + body. Detects the SSRF
//! *target* (metadata IP/host, SSRF-specific schemes, loopback/private/obfuscated
//! IPs), not bare http/https/ftp/file (those are RFI/LFI). Benign cases avoid
//! private/loopback IPs and bare URLs (the latter fire rfi-remote-url at PL3).
//! Rules (paranoia): ssrf-cloud-metadata 1, ssrf-dangerous-scheme 1,
//! ssrf-loopback 2, ssrf-ip-obfuscation 2, ssrf-private-ip 3.

use crate::{Case, Expect, Field, Module};

pub static CASES: &[Case] = &[
    // ── malicious: one per rule ────────────────────────────────────────────────
    Case {
        id: "ssrf-cloud-metadata-query",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://169.254.169.254/latest/meta-data/" },
        min_pl: 1,
        expect: Expect::Triggers,
        // Declared overlap (ARCHITECTURE §8): 169.254.169.254 also matches
        // ssrf-private-ip (link-local, PL3) and rfi-remote-url (PL3). Assert the
        // cloud-metadata rule, which is the point.
        rules: &["ssrf-cloud-metadata"],
        desc: "cloud instance-metadata endpoint; declared overlap with private-ip",
    },
    Case {
        id: "ssrf-dangerous-scheme-query",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "gopher://host.example/_payload" },
        min_pl: 1,
        expect: Expect::Triggers,
        rules: &["ssrf-dangerous-scheme"],
        desc: "gopher:// SSRF-specific scheme (isolated from loopback)",
    },
    Case {
        id: "ssrf-loopback-query",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://localhost:8080/admin" },
        min_pl: 2,
        expect: Expect::Triggers,
        // also fires rfi-remote-url (PL3 http://) — assert the loopback rule.
        rules: &["ssrf-loopback"],
        desc: "loopback host (Warning/PL2)",
    },
    Case {
        id: "ssrf-ip-obfuscation-query",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://2130706433/" },
        min_pl: 2,
        expect: Expect::Triggers,
        // also fires rfi-remote-url (PL3) — assert the obfuscation rule.
        rules: &["ssrf-ip-obfuscation"],
        desc: "decimal-encoded 127.0.0.1 (Warning/PL2)",
    },
    Case {
        id: "ssrf-private-ip-query",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://192.168.1.1/internal" },
        min_pl: 3,
        expect: Expect::Triggers,
        // also fires rfi-remote-url (PL3) — assert the private-ip rule.
        rules: &["ssrf-private-ip"],
        desc: "RFC1918 private address (Notice/PL3)",
    },
    // ── E-3a: IPv6 loopback (EXTREME follow-on, report v2-extreme) ──────────────
    Case {
        id: "ssrf-ipv6-loopback-compressed",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://[::1]:6379/" },
        min_pl: 2,
        expect: Expect::Triggers,
        rules: &["ssrf-loopback"],
        desc: "E-3a: `[::1]` IPv6 loopback — the old `\\[::1\\]` sat inside dead `\\b…\\b` boundaries",
    },
    Case {
        id: "ssrf-ipv6-loopback-expanded",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://[0:0:0:0:0:0:0:1]/" },
        min_pl: 2,
        expect: Expect::Triggers,
        rules: &["ssrf-loopback"],
        desc: "E-3a: fully expanded IPv6 loopback `[0:0:0:0:0:0:0:1]`",
    },
    // ── known gaps (ARCHITECTURE §8): tracked, never gate ───────────────────────
    Case {
        id: "ssrf-gap-decimal-metadata",
        module: Module::Ssrf,
        field: Field::Query { name: "host", value: "2852039166" },
        min_pl: 1,
        expect: Expect::ExpectedMiss { until_phase: None },
        rules: &[],
        desc: "169.254.169.254 in decimal — uncovered (obfuscation rule only covers 127.0.0.1)",
    },
    Case {
        id: "ssrf-gap-ipv6-ula",
        module: Module::Ssrf,
        field: Field::Query { name: "host", value: "[fc00::1]" },
        min_pl: 3,
        expect: Expect::ExpectedMiss { until_phase: None },
        rules: &[],
        desc: "IPv6 ULA fc00::/7 — uncovered (coverage limited to [::1] and fd00:ec2::254)",
    },
    Case {
        id: "ssrf-gap-ipv6-link-local",
        module: Module::Ssrf,
        field: Field::Query { name: "host", value: "[fe80::1]" },
        min_pl: 3,
        expect: Expect::ExpectedMiss { until_phase: None },
        rules: &[],
        desc: "IPv6 link-local fe80::/10 — uncovered",
    },
    // ── benign ──────────────────────────────────────────────────────────────────
    Case {
        id: "ssrf-benign-public-host",
        module: Module::Ssrf,
        field: Field::Query { name: "host", value: "shop.example.com" },
        min_pl: 1,
        expect: Expect::Clean,
        rules: &[],
        desc: "bare public hostname, no scheme and not an internal target",
    },
    Case {
        id: "ssrf-benign-public-ip",
        module: Module::Ssrf,
        field: Field::Query { name: "resolver", value: "8.8.8.8" },
        min_pl: 1,
        expect: Expect::Clean,
        rules: &[],
        desc: "public IP, not in any private/loopback range",
    },
    Case {
        id: "ssrf-benign-version-string",
        module: Module::Ssrf,
        field: Field::Query { name: "v", value: "release 10.2 build 7" },
        min_pl: 1,
        expect: Expect::Clean,
        rules: &[],
        desc: "version-like string that is not a full dotted-quad private IP",
    },
    Case {
        id: "ssrf-benign-public-ipv6",
        module: Module::Ssrf,
        // No scheme: a bare `http://` URL fires rfi-remote-url at PL3 (see header note);
        // the host alone isolates the loopback FP guard.
        field: Field::Query { name: "host", value: "[2001:db8::1]" },
        min_pl: 1,
        expect: Expect::Clean,
        rules: &[],
        desc: "E-3a FP guard: public/documentation IPv6 — bracket body is not all-zeros-ending-in-1, so no loopback match",
    },
    // ── FIX-NONASCII: word boundaries next to non-ASCII characters ─────────────────
    // ZWJ, ZWNJ, CGJ and the variation selectors are Unicode word characters, so a Unicode
    // `\b` saw no boundary between them and `localhost` / an IP: these evaded. IDNA2003 /
    // nameprep (RFC 3454 B.1: Python's `idna` codec, `socket.getaddrinfo`) maps them to
    // nothing, so the host resolves as the bare loopback / private address.
    Case {
        id: "ssrf-nonascii-zwj-after-localhost",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://localhost\u{200D}/admin" },
        min_pl: 2,
        expect: Expect::Triggers,
        rules: &["ssrf-loopback"],
        desc: "FIX-NONASCII: ZWJ after `localhost` (nameprep deletes it); evaded the Unicode \\b",
    },
    Case {
        id: "ssrf-nonascii-zwj-after-loopback-ip",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://127.0.0.1\u{200D}/" },
        min_pl: 2,
        expect: Expect::Triggers,
        rules: &["ssrf-loopback"],
        desc: "FIX-NONASCII: ZWJ after `127.0.0.1`; evaded the Unicode \\b",
    },
    Case {
        id: "ssrf-nonascii-cgj-after-localhost",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://localhost\u{034F}/" },
        min_pl: 2,
        expect: Expect::Triggers,
        rules: &["ssrf-loopback"],
        desc: "FIX-NONASCII: combining grapheme joiner (a mark) after `localhost`; evaded the Unicode \\b",
    },
    Case {
        id: "ssrf-nonascii-vs16-after-localhost",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://localhost\u{FE0F}/" },
        min_pl: 2,
        expect: Expect::Triggers,
        rules: &["ssrf-loopback"],
        desc: "FIX-NONASCII: variation selector 16 after `localhost`; evaded the Unicode \\b",
    },
    Case {
        id: "ssrf-nonascii-zwnj-before-localhost",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://\u{200C}localhost/" },
        min_pl: 2,
        expect: Expect::Triggers,
        rules: &["ssrf-loopback"],
        desc: "FIX-NONASCII: ZWNJ before `localhost`; evaded the Unicode \\b",
    },
    Case {
        id: "ssrf-nonascii-zwj-after-private-ip",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://10.0.0.1\u{200D}/" },
        min_pl: 3,
        expect: Expect::Triggers,
        rules: &["ssrf-private-ip"],
        desc: "FIX-NONASCII: ZWJ after a private IP; evaded the Unicode \\b",
    },
    Case {
        id: "ssrf-nonascii-arabic-digit-private-ip",
        module: Module::Ssrf,
        field: Field::Query { name: "url", value: "http://10.0.0.\u{0661}/" },
        min_pl: 3,
        expect: Expect::Triggers,
        rules: &["ssrf-private-ip"],
        desc: "FIX-NONASCII: last octet an Arabic-Indic digit (JVMs before allowAmbiguousIPAddressLiterals read it as 1); \
               kept by the explicit end class, an ASCII \\b would lose it",
    },
];
