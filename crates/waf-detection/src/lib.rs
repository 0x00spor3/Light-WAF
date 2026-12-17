// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

pub mod crs;
pub mod evasion;
pub mod graphql;
pub mod grpc;
pub mod header_injection;
pub mod ldap;
pub mod lfi_rfi;
pub mod mail;
pub mod nosql;
pub mod path_traversal;
pub mod rate_limit;
pub mod rce;
pub mod request_smuggling;
pub mod scanner;
pub mod sqli;
pub mod ssi;
pub mod ssrf;
pub mod ssti;
pub mod xss;
pub mod xxe;

use regex::{RegexSet, RegexSetBuilder};
use waf_core::{ParsedBody, RequestContext, Severity};
use waf_normalizer::body::multipart_field_text;
use waf_normalizer::url::canonicalize_multipart_field;

/// Highest paranoia level any shipped rule currently declares. The config
/// contract allows up to `waf_core::MAX_PARANOIA_LEVEL` (4), but no rule uses 4
/// yet — so a higher `paranoia_level` activates no additional rules. The proxy
/// logs this at startup so PL4 is "empty but legal", never silently == PL3.
/// Bump this when the first higher-paranoia rule is added.
pub const HIGHEST_RULE_PARANOIA: u8 = 3;

// ── Rule ──────────────────────────────────────────────────────────────────────

/// A single detection rule: an id (used as `rule_id` in the emitted decision),
/// a regex pattern compiled into a `RegexSet` at module init time, a severity
/// class (mapped to points by the pipeline), and the minimum paranoia level at
/// which the rule becomes active.
pub struct Rule {
    pub id: &'static str,
    pub pattern: &'static str,
    pub severity: Severity,
    /// Minimum configured paranoia level (1..=4) for this rule to be compiled.
    pub paranoia: u8,
}

// ── shared helpers ────────────────────────────────────────────────────────────

/// Return the indices of every pattern in `rule_set` that matches at least one
/// of the given values, deduplicated and sorted. A rule that matches in several
/// values (query + body + cookie) is counted once, mirroring CRS semantics.
pub(crate) fn all_matches(
    rule_set: &regex::RegexSet,
    values: impl Iterator<Item = impl AsRef<str>>,
) -> Vec<usize> {
    let mut matched = vec![false; rule_set.len()];
    for v in values {
        for idx in rule_set.matches(v.as_ref()).into_iter() {
            matched[idx] = true;
        }
    }
    matched
        .iter()
        .enumerate()
        .filter_map(|(i, &hit)| if hit { Some(i) } else { None })
        .collect()
}

// ── content prefilter (Fase 7 / Pilastro 3: sound fast-path skip) ─────────────

/// A list of `(rule_id, pattern)` for one scope bucket of the content prefilter.
pub type RuleList = Vec<(&'static str, &'static str)>;

/// `(rule_id, pattern)` for every CONTENT-inspection rule active at `paranoia`,
/// split into two **scope buckets** (request_smuggling is excluded — it is
/// structural framing validation, not regex content inspection, and always runs in
/// the connection phase). Single source for the prefilter, so it cannot drift from
/// the per-module rules.
///
/// - `main`: every rule whose pattern is safe to scan over a **superset** of the
///   fields it inspects ({path, query, cookies, headers, body}) — the 6 content
///   modules plus the non-host header-injection rules. Over-scanning is sound
///   (it can only over-flag → run the full path), and these patterns are specific
///   enough not to match benign paths/headers.
/// - `host`: the host-only header-injection rule(s) (`Scope::HostHeaders`), whose
///   broad `[/@]` pattern MUST be scanned **only** against host header values —
///   scanning it over the path (always `/`) is what made a global union useless.
pub fn content_rules_split(paranoia: u8) -> (RuleList, RuleList) {
    let mut main: RuleList = Vec::new();
    let mut host: RuleList = Vec::new();
    for table in [
        sqli::SQLI_RULES,
        xss::XSS_RULES,
        path_traversal::PATH_TRAVERSAL_RULES,
        rce::RCE_RULES,
        lfi_rfi::LFI_RFI_RULES,
        ssrf::SSRF_RULES,
        ldap::LDAP_RULES,
        nosql::NOSQL_RULES,
        mail::MAIL_RULES,
        ssti::SSTI_RULES,
        scanner::SCANNER_RULES,
        ssi::SSI_RULES,
        xxe::XXE_RULES,
    ] {
        for r in table.iter().filter(|r| r.paranoia <= paranoia) {
            main.push((r.id, r.pattern));
        }
    }
    for (id, pattern, par, host_only) in header_injection::rule_meta() {
        if par <= paranoia {
            if host_only {
                host.push((id, pattern));
            } else {
                main.push((id, pattern));
            }
        }
    }
    (main, host)
}

/// Lazy-DFA cache budget (`dfa_size_limit`, per cache) of the datapath `RegexSet`s that
/// need more than the `regex` default: the content prefilter's unions and, since M2
/// famiglia 6, the `sqli` module's set.
///
/// The `regex` crate runs a `RegexSet` on its lazy DFA only when the cache can hold the
/// automaton's MINIMUM set of states; otherwise it falls back, silently, to the PikeVM,
/// ~1000× slower (a 1 MB value: ~2 s instead of ~1.3 ms, on every request). The default
/// budget is 2 MiB, and the MAIN union of every content rule already needs ~1.7 MiB of
/// it, so the next detection rule would cross the cliff. These sets therefore get their
/// own budget, with headroom: the cache is allocated on demand (a scan only fills the
/// states it visits), one per thread that runs the set. 8 MiB is the budget as `regex`
/// counts it (its tables' length, not their capacity); the heap is higher: ~11 MiB per
/// cache measured on a cache-churning 1 MB input (ARCHITECTURE §7, memory figures).
/// `tests/dfa_cache_budget.rs` pins that every datapath `RegexSet` needs at most HALF
/// of its budget.
pub const LAZY_DFA_CACHE_BYTES: usize = 8 << 20;

/// A sound, **scope-aware** skip-prefilter: per-scope unions (`RegexSet`) of the
/// active content patterns, evaluated over the **canonical** surface (§6).
///
/// Soundness is by construction *per scope*: each rule's pattern is scanned over a
/// **superset** of the fields it actually inspects, so a clean result on every
/// scanned surface proves no content rule matches → the full inspection would
/// return Allow → the caller may safely skip it. The check can only err toward
/// "candidate" (run the full path), never toward a wrong skip.
///
/// NB: a character-class pre-check (looking for `<`/`'`/`%`/…) would be UNSOUND —
/// keyword rules match plain alphanumerics (`union select`, `sleep(`, `/etc/passwd`)
/// and normalization turns `%3C`/fullwidth into `<` — so this MUST stay a regex
/// union over the same patterns and the same canonical surface as the modules.
pub struct ContentPrefilter {
    /// Scanned over path + query + cookies + headers + body.
    main: RegexSet,
    /// Scanned over host header values only.
    host: RegexSet,
    /// G-3: Mongo operator in KEY position (always-on, like the nosql module's dedicated
    /// scan — it is Critical/PL-independent, so it is NOT part of the paranoia-gated union).
    operator_key: regex::Regex,
    /// E-4: prototype-pollution gadget in KEY position (always-on, same model as `operator_key`).
    proto_pollution: regex::Regex,
    main_ids: Vec<&'static str>,
    host_ids: Vec<&'static str>,
}

impl ContentPrefilter {
    /// Build the scope-aware prefilter for all content rules active at `paranoia`.
    pub fn new(paranoia: u8) -> Self {
        let (main_rules, host_rules) = content_rules_split(paranoia);
        // Explicit lazy-DFA budget: see `LAZY_DFA_CACHE_BYTES`.
        let main = RegexSetBuilder::new(main_rules.iter().map(|(_, p)| *p))
            .dfa_size_limit(LAZY_DFA_CACHE_BYTES)
            .build()
            .expect("content prefilter MAIN union compilation failed");
        let host = RegexSetBuilder::new(host_rules.iter().map(|(_, p)| *p))
            .dfa_size_limit(LAZY_DFA_CACHE_BYTES)
            .build()
            .expect("content prefilter HOST union compilation failed");
        Self {
            main,
            host,
            operator_key: regex::Regex::new(nosql::NOSQL_OPERATOR_KEY_PATTERN)
                .expect("content prefilter operator-key compilation failed"),
            proto_pollution: regex::Regex::new(nosql::PROTO_POLLUTION_KEY_PATTERN)
                .expect("content prefilter proto-pollution compilation failed"),
            main_ids: main_rules.iter().map(|(id, _)| *id).collect(),
            host_ids: host_rules.iter().map(|(id, _)| *id).collect(),
        }
    }

    /// All rule_ids covered (main + host) — total-completeness assertions.
    pub fn rule_ids(&self) -> Vec<&'static str> {
        self.main_ids.iter().chain(&self.host_ids).copied().collect()
    }

    /// rule_ids in the host-only bucket — scope-correspondence assertions (must be
    /// exactly the `Scope::HostHeaders` rules, never a content rule).
    pub fn host_rule_ids(&self) -> &[&'static str] {
        &self.host_ids
    }

    /// `true` = at least one pattern *might* match the canonical surface → the full
    /// inspection MUST run. `false` = **provably** no content rule can match → the
    /// caller may skip inspection and treat the request as Allow.
    pub fn is_candidate(&self, ctx: &RequestContext) -> bool {
        let n = &ctx.normalized;
        // MAIN bucket over the superset surface.
        if self.main_hit(&n.path) {
            return true;
        }
        for (_, v) in n.query_params.iter().chain(&n.cookies).chain(&n.headers) {
            if self.main_hit(v) {
                return true;
            }
        }
        if body_str_values(&n.body).iter().any(|v| self.main_hit(v)) {
            return true;
        }
        // G-3 / E-4 soundness: the nosql module inspects KEY strings (param names + JSON/form
        // keys) with always-on operator + prototype-pollution scans, so the prefilter must
        // scan the same keys or it would wrongly skip `q[$ne]` / `{"$gt":…}` / `{"__proto__":…}`.
        {
            let key_hit = |k: &str| self.operator_key.is_match(k) || self.proto_pollution.is_match(k);
            if n.query_params.iter().any(|(k, _)| key_hit(k))
                || crate::nosql::body_key_strings(&n.body).iter().any(|k| key_hit(k))
            {
                return true;
            }
        }
        // Base64-DERIVED surface (10c): the modules inspect `derived_decoded`, so the
        // prefilter MUST scan it too — else a Base64Flat payload (raw value matches no
        // pattern) would be wrongly skipped by the fast-path while full inspection
        // fires on the decode. Soundness = scan the same surface the modules read.
        if n.derived_decoded.iter().any(|v| self.main_hit(v)) {
            return true;
        }
        // HOST bucket over host header values only.
        n.headers
            .iter()
            .filter(|(name, _)| name == "host" || name == "x-forwarded-host")
            .any(|(_, v)| self.host.is_match(v))
    }

    /// `main` union hit on the value OR on its SQL-comment-collapsed form OR on its host-name
    /// lookup copy. G-1 / M2 famiglia 5: the sqli module inspects `UNION/**/SELECT` and
    /// `UNION#x` + LF + `SELECT` after collapsing the comments to a space
    /// (`sqli::collapse_sql_comments`). FIX-CANON R2: the ssrf module also inspects each value
    /// with the characters a resolver deletes removed (`ssrf::host_lookup_copy`). The prefilter
    /// must test the SAME surfaces or it would wrongly skip them.
    fn main_hit(&self, v: &str) -> bool {
        self.main.is_match(v)
            || crate::sqli::collapse_sql_comments(v).is_some_and(|c| self.main.is_match(&c))
            || crate::ssrf::host_lookup_copy(v).is_some_and(|c| self.main.is_match(&c))
    }
}

/// Header VALUES that content modules inspect — the closed allowlist (P1-B):
/// `Referer`, `X-Forwarded-{For,Host,Proto}` and custom `x-*`, minus the deny-list
/// (auth/cookie/UA/negotiation/content-*/validators/hop-by-hop/`*-token`). gotestwaf
/// injects payloads into `X-<random>` headers; this is the surface that reaches them.
/// The prefilter already over-scans ALL headers (sound); the modules read this subset.
pub(crate) fn inspectable_header_values(ctx: &RequestContext) -> impl Iterator<Item = &str> {
    ctx.normalized
        .headers
        .iter()
        .filter(|(name, _)| waf_normalizer::header_content_inspectable(name))
        .map(|(_, v)| v.as_str())
}

/// Every string the content modules and the content prefilter read from a normalized request:
/// path, raw query, query / cookie / header names and values, the body values
/// ([`body_str_values`], which decodes the multipart fields), the body keys and the derived
/// channel. The module-local copies (SQL comment collapse, `ssrf::host_lookup_copy`) are made
/// from these by deleting or replacing ASCII, so they add no character.
///
/// For the permanent guard of FIX-CANON R1 (`waf-corpus/tests/fallback_marker_scrub.rs`): none of
/// these may hold a U+FFFE the multipart fallback did not write. Not used on the datapath.
pub fn inspected_values(ctx: &RequestContext) -> Vec<String> {
    let n = &ctx.normalized;
    let mut out = vec![n.path.clone()];
    out.extend(n.query.iter().cloned());
    for (k, v) in n.query_params.iter().chain(&n.cookies).chain(&n.headers) {
        out.push(k.clone());
        out.push(v.clone());
    }
    out.extend(body_str_values(&n.body));
    out.extend(nosql::body_key_strings(&n.body).into_iter().map(str::to_owned));
    out.extend(n.derived_decoded.iter().cloned());
    out
}

/// Collect all inspectable string values from a parsed body.
pub(crate) fn body_str_values(body: &ParsedBody) -> Vec<String> {
    match body {
        ParsedBody::FormUrlEncoded(params) => {
            params.iter().map(|(_, v)| v.clone()).collect()
        }
        ParsedBody::JsonFlattened(pairs) => {
            pairs.iter().map(|(_, v)| v.clone()).collect()
        }
        ParsedBody::Multipart(fields) => {
            // Field-coverage (10b-cont fix): inspect EVERY part field — the form
            // `name`, the `filename`, AND the value — because gotestwaf's
            // `community-lfi-multipart` smuggles the traversal in the part `name`
            // (no filename) or in the value, often double-/overlong-encoded. Each is
            // run through `canonicalize_multipart_field` (recursive decode + overlong
            // UTF-8 collapse + NFKC) so `%25C0%25AE…` / `..%2f` resolve to `../`
            // BEFORE the rules see them. Binary file uploads contribute name+filename
            // only, see `multipart_field_text` for what counts as one.
            let mut out = Vec::with_capacity(fields.len() * 2);
            for f in fields {
                out.push(canonicalize_multipart_field(&f.name));
                if let Some(filename) = &f.filename {
                    out.push(canonicalize_multipart_field(filename));
                }
                if let Some(s) = multipart_field_text(f) {
                    out.push(canonicalize_multipart_field(&s));
                }
            }
            out
        }
        ParsedBody::Raw(bytes) => {
            // A Raw body is scanned as text ONLY when it IS text. A NUL byte marks a BINARY
            // body — e.g. a gRPC framed protobuf message (the flag/length header bytes are
            // NUL) — whose real content is extracted structurally into the derived channel,
            // not scanned as a raw string. Scanning the framing bytes would false-positive
            // (the frame header trips `pt-null-byte`; the `0x0a` field tag trips
            // `hdr-crlf-in-body`). Non-gRPC binary bodies are likewise covered by the
            // derived channel (`canonicalize_value` + `derive_variants`), so this loses no
            // coverage.
            match std::str::from_utf8(bytes) {
                Ok(s) if !bytes.contains(&0) => vec![s.to_owned()],
                _ => vec![],
            }
        }
        ParsedBody::None => vec![],
    }
}
