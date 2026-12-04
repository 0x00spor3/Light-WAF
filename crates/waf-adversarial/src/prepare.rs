// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Seed preparation for the search: turn a [`Seed`] into the [`Subject`] the mutators
//! work on, WITHOUT guessing.
//!
//! Two problems inherited from PR-3 are solved here:
//!
//! 1. **Raw channels.** An imported corpus seed keeps its original channel, and a raw
//!    channel carries a whole field (`{"id":"1 AND SLEEP(5)"}`, `id=1; DROP …`, a whole
//!    multipart body): lexing it as SQL is not meaningful. [`extract_value`] pulls the
//!    one SQL value out of the framing and re-expresses it in the equivalent VALUE
//!    channel (`Json`, `Form`, `Cookie`, `Query`, `Multipart`), so the mutators see only
//!    the value and the probe still carries the same field. Shapes it cannot extract
//!    exactly (several fields, unusual framing) are refused, never approximated. The
//!    search additionally checks, per PL, that the extracted probe scores exactly like
//!    the raw one before using it (`search`).
//! 2. **Unknown contexts.** A seed's own `context` wins; otherwise a reviewed
//!    `[[corpus_context]]` override ([`crate::seeds::SeedSet::context_of`]); otherwise
//!    the lexer's grammar ([`lex_auto`], which marks every ambiguous region opaque).
//!
//! A seed that keeps no mutation point says why ([`ZeroReason`]).
//!
//! PR-6b: generic over the grammar ([`Target`]). Both problems are solved the same way
//! for XSS: [`extract_value`] is about the channel framing, not the language, and the
//! context comes from the seed, then a reviewed `[[corpus_context]]` entry of the module
//! ([`SeedSet::context_for`]), then the grammar.

use std::fmt;

use crate::mutator::{Mutator, Sql, Subject};
use crate::probe::{json_nested, Channel, Probe};
use crate::seeds::{Seed, SeedSet};
use crate::target::Target;

/// Where the subject's context came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContextSource {
    /// The seed's own `context` field.
    Seed,
    /// A reviewed `[[corpus_context]]` entry.
    Override,
    /// [`lex_auto`]: one possible reading, or `Unknown` with the ambiguous regions opaque.
    Grammar,
    /// Not lexed: the value could not be isolated ([`ZeroReason`]).
    None,
}

impl fmt::Display for ContextSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ContextSource::Seed => "seed",
            ContextSource::Override => "override",
            ContextSource::Grammar => "grammar",
            ContextSource::None => "-",
        })
    }
}

/// Why a prepared seed has no payload mutation point.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZeroReason {
    /// The context stays unknown and every region that could be the application's
    /// string is opaque (conservative, as in PR-3).
    UnknownContext,
    /// The raw field has no single SQL value that can be isolated exactly.
    NotExtractable(&'static str),
    /// The value is encoded (base64, UTF-16): mutating its text is meaningless without
    /// an encoding mutator (S8, PR-8).
    Encoded(&'static str),
    /// The extracted value does not score like the raw field at this PL (checked by the
    /// search): the raw field is kept, unmutated.
    ExtractionDiverges,
    /// The seed's payload cannot be carried intact by its own channel
    /// ([`crate::transport::untransportable`]): the request it describes is not the one the
    /// server would receive, so the seed is EXCLUDED — not searched, reported with the reason.
    Untransportable(&'static str),
    /// Lexed in a known context, but no payload mutator applies.
    NoPoint,
}

impl ZeroReason {
    /// The reason in words, `noun` naming the value ([`crate::target::Target::VALUE_NOUN`]:
    /// "SQL value", "value"). `Display` is the SQLi wording.
    pub fn describe(&self, noun: &str) -> String {
        match self {
            ZeroReason::NotExtractable(why) => format!("raw field, no single {noun}: {why}"),
            other => other.to_string(),
        }
    }
}

impl fmt::Display for ZeroReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZeroReason::UnknownContext => f.write_str("context not determinable: ambiguous regions stay opaque"),
            ZeroReason::NotExtractable(why) => write!(f, "raw field, no single SQL value: {why}"),
            ZeroReason::Encoded(what) => write!(f, "encoded value ({what}): needs an encoding mutator (S8, PR-8)"),
            ZeroReason::ExtractionDiverges => f.write_str("extracted value does not score like the raw field"),
            ZeroReason::Untransportable(why) => write!(f, "excluded, not searched: its channel cannot carry the payload ({why})"),
            ZeroReason::NoPoint => f.write_str("no payload mutator applies"),
        }
    }
}

/// A seed ready for the search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared<L: Target = Sql> {
    /// What the mutators start from (channel + tokens).
    pub subject: Subject<L>,
    /// The seed's own probe, as loaded.
    pub raw: Probe,
    /// The subject's channel was extracted from a raw one.
    pub extracted: bool,
    pub context_source: ContextSource,
    /// Application points of the payload mutators (everything but the channel move) on
    /// the subject.
    pub points: usize,
    /// Application points of the channel mutator (S10 / X7, [`Target::CHANNEL_MUTATOR`]).
    pub channel_points: usize,
    /// Set when `points == 0`.
    pub zero: Option<ZeroReason>,
}

impl<L: Target> Prepared<L> {
    /// The raw field kept as one opaque token: no mutator can act on it.
    fn opaque(seed: &Seed, reason: ZeroReason) -> Self {
        let tokens = vec![L::opaque(&seed.probe.payload)];
        Prepared {
            subject: Subject { channel: seed.probe.channel.clone(), context: L::unknown_context(), tokens },
            raw: seed.probe.clone(),
            extracted: false,
            context_source: ContextSource::None,
            points: 0,
            channel_points: 0,
            zero: Some(reason),
        }
    }

    /// The fallback the search uses when the extracted value scores differently from
    /// the raw field ([`ZeroReason::ExtractionDiverges`]).
    pub fn diverging(seed: &Seed) -> Self {
        Self::opaque(seed, ZeroReason::ExtractionDiverges)
    }

    /// The seed is excluded from the search: its own channel cannot carry its payload
    /// ([`ZeroReason::Untransportable`]).
    pub fn excluded(&self) -> bool {
        matches!(self.zero, Some(ZeroReason::Untransportable(_)))
    }
}

/// Prepare `seed` (context from `set`, see [`SeedSet::context_for`]) for `mutators`.
pub fn prepare<L: Target>(seed: &Seed, set: &SeedSet, mutators: &[Box<dyn Mutator<L>>]) -> Prepared<L> {
    let (probe, extracted) = match extract_value(&seed.probe) {
        Ok(Some(value)) => (value, true),
        Ok(None) => (seed.probe.clone(), false),
        Err(why) => return Prepared::opaque(seed, ZeroReason::NotExtractable(why)),
    };
    // A seed its own channel cannot carry describes a request the server would not
    // receive: excluded, with the reason (the same guard the channel moves use).
    if let Some(why) = crate::transport::untransportable(&probe.channel, &probe.payload) {
        return Prepared::opaque(seed, ZeroReason::Untransportable(why));
    }
    if let Some(what) = encoding_of(&probe.payload) {
        if what == "UTF-16" {
            return Prepared::opaque(seed, ZeroReason::Encoded(what));
        }
    }
    let explicit = L::context_from_seed(&seed.context);
    let (context, tokens, context_source) = match set.context_for::<L>(seed) {
        Some(ctx) => {
            let source = if explicit.is_some() { ContextSource::Seed } else { ContextSource::Override };
            (ctx, L::lex(&probe.payload, ctx), source)
        }
        None => {
            let (ctx, tokens) = L::lex_auto(&probe.payload);
            (ctx, tokens, ContextSource::Grammar)
        }
    };
    let subject = Subject { channel: probe.channel.clone(), context, tokens };
    let (mut points, mut channel_points) = (0, 0);
    for m in mutators {
        let n = m.points(&subject).len();
        if m.id() == L::CHANNEL_MUTATOR {
            channel_points += n;
        } else {
            points += n;
        }
    }
    let zero = (points == 0).then(|| {
        if let Some(what) = encoding_of(&probe.payload) {
            ZeroReason::Encoded(what)
        } else if L::is_unknown(context) {
            ZeroReason::UnknownContext
        } else {
            ZeroReason::NoPoint
        }
    });
    Prepared { subject, raw: seed.probe.clone(), extracted, context_source, points, channel_points, zero }
}

/// `Some("UTF-16")` for NUL-interleaved text, `Some("base64")` for one long base64 /
/// base64url word; `None` otherwise. Only used to EXPLAIN a seed (and to refuse lexing
/// UTF-16), never to decode.
fn encoding_of(payload: &str) -> Option<&'static str> {
    let nul = payload.bytes().filter(|&b| b == 0).count();
    if payload.len() >= 8 && nul * 3 >= payload.len() {
        return Some("UTF-16");
    }
    let b64 = payload.len() >= 24
        && payload.trim_end_matches('=').bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'));
    b64.then_some("base64")
}

/// The single SQL value of a RAW channel, re-expressed in the equivalent value channel:
/// - `Ok(None)`: the channel already carries a value (query, form, JSON leaf, cookie,
///   header, multipart part, path, gRPC string) or a raw body whose whole text IS the
///   inspected value (`text/plain`, `application/xml`, …): nothing to extract;
/// - `Ok(Some(probe))`: the value and its channel;
/// - `Err(reason)`: a raw field with no single value that can be isolated exactly.
///
/// Exactness: the JSON and cookie forms re-render byte for byte (checked here); form and
/// raw-query values are percent-decoded once, exactly as the normalizer's first pass
/// does, and re-encoded by the value channel; a multipart part is re-framed by the
/// corpus harness (CRLF, its boundary). The search checks, per PL, that the extracted
/// probe scores like the raw one before using it.
pub fn extract_value(probe: &Probe) -> Result<Option<Probe>, &'static str> {
    let p = probe.payload.as_str();
    match &probe.channel {
        Channel::JsonRaw => json_leaf(p).map(Some),
        Channel::FormRaw => single_pair(p, '&')
            .ok_or("form body with several fields")
            .and_then(|(k, v)| {
                let (name, value) = (form_decode(k).ok_or("form name not decodable")?, form_decode(v).ok_or("form value not decodable")?);
                Ok(Some(Probe::new(Channel::Form { name }, value)))
            }),
        Channel::CookieRaw => {
            let (name, value) = single_pair(p, ';').ok_or("Cookie header with several cookies")?;
            if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err("cookie name empty or padded");
            }
            Ok(Some(Probe::new(Channel::Cookie { name: name.to_string() }, value)))
        }
        Channel::RawQuery => {
            let (k, v) = single_pair(p, '&').ok_or("query string with several parameters")?;
            let name = form_decode(k).ok_or("query name not decodable")?;
            let value = form_decode(v).ok_or("query value not decodable")?;
            Ok(Some(Probe::new(Channel::Query { name }, value)))
        }
        Channel::RawBody { content_type } => {
            let ct = content_type.to_ascii_lowercase();
            if ct.contains("json") || (ct.is_empty() && p.trim_start().starts_with('{')) {
                json_leaf(p).map(Some)
            } else if ct.starts_with("multipart/form-data") {
                multipart_part(p, content_type).map(Some)
            } else if ct.contains("x-www-form-urlencoded") {
                extract_value(&Probe::new(Channel::FormRaw, p))
            } else {
                Ok(None)
            }
        }
        Channel::Get { .. } => Err("GET with an explicit path: no value channel keeps the path"),
        Channel::Post { .. } => Err("POST with an explicit path: no value channel keeps the path"),
        Channel::Query { .. }
        | Channel::Form { .. }
        | Channel::Json { .. }
        | Channel::Grpc
        | Channel::Multipart { .. }
        | Channel::Cookie { .. }
        | Channel::Header { .. }
        | Channel::Path => Ok(None),
    }
}

/// `k=v` with no `sep` anywhere (exactly one pair).
fn single_pair(s: &str, sep: char) -> Option<(&str, &str)> {
    if s.contains(sep) {
        return None;
    }
    s.split_once('=')
}

/// `application/x-www-form-urlencoded` decoding (`+` → space, `%XX`), strict UTF-8.
/// One pass, like the normalizer's first pass (`waf_normalizer::url`).
fn form_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            // Same condition as `waf_normalizer::url::percent_decode`.
            b'%' if i + 2 < b.len() && hex(b[i + 1]).is_some() && hex(b[i + 2]).is_some() => {
                out.push((hex(b[i + 1])? << 4) | hex(b[i + 2])?);
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// `{"k1":{"k2":…"leaf"…}}` → `Json { path: [k1, k2, …] }` + the unescaped leaf, only
/// when [`json_nested`] re-renders the body BYTE FOR BYTE (so the request is identical).
fn json_leaf(body: &str) -> Result<Probe, &'static str> {
    const SHAPE: &str = "JSON body is not one string leaf under single-key objects";
    let mut path = Vec::new();
    let mut rest = body;
    loop {
        if let Some(obj) = rest.strip_prefix('{') {
            let (key, after) = json_string(obj).ok_or(SHAPE)?;
            rest = after.strip_prefix(':').ok_or(SHAPE)?;
            path.push(key);
        } else {
            let (leaf, after) = json_string(rest).ok_or(SHAPE)?;
            let closing = "}".repeat(path.len());
            if after != closing {
                return Err(SHAPE);
            }
            if json_nested(&path, &leaf) != body {
                return Err("JSON body not in the canonical compact form");
            }
            return Ok(Probe::new(Channel::Json { path }, leaf));
        }
    }
}

/// Parse one JSON string at the start of `s`: (unescaped value, rest after the quote).
fn json_string(s: &str) -> Option<(String, &str)> {
    let mut chars = s.strip_prefix('"')?.char_indices();
    let body = &s[1..];
    let mut out = String::new();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &body[i + 1..])),
            '\\' => {
                let (_, e) = chars.next()?;
                out.push(match e {
                    '"' => '"',
                    '\\' => '\\',
                    '/' => '/',
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'u' => {
                        let mut code = 0u32;
                        for _ in 0..4 {
                            code = code * 16 + chars.next()?.1.to_digit(16)?;
                        }
                        // Surrogate pairs are not needed by the canonical form
                        // (`json_nested` writes non-ASCII verbatim): refuse them.
                        char::from_u32(code)?
                    }
                    _ => return None,
                });
            }
            c if (c as u32) < 0x20 => return None,
            c => out.push(c),
        }
    }
    None
}

/// One `multipart/form-data` part with only a `Content-Disposition: form-data;
/// name="…"[; filename="…"]` header → a `Multipart` probe whose payload is the part that
/// carries the attack ([`crate::probe::attack_part`]: the content unless the name or the
/// filename is not a plain token).
fn multipart_part(body: &str, content_type: &str) -> Result<Probe, &'static str> {
    const SHAPE: &str = "multipart body is not one part with a lone Content-Disposition header";
    let boundary = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim_matches('"'))
        .filter(|b| !b.is_empty())
        .ok_or("multipart without a boundary")?;
    let delim = format!("--{boundary}");
    let rest = body.strip_prefix(&delim).ok_or(SHAPE)?;
    let nl = if rest.starts_with("\r\n") { "\r\n" } else if rest.starts_with('\n') { "\n" } else { return Err(SHAPE) };
    let rest = &rest[nl.len()..];
    let (header, rest) = rest.split_once(nl).ok_or(SHAPE)?;
    let rest = rest.strip_prefix(nl).ok_or(SHAPE)?; // exactly one header line, then a blank line
    let end = format!("{nl}{delim}--{nl}");
    let content = rest.strip_suffix(&end).ok_or(SHAPE)?;
    if content.contains(&delim) {
        return Err("multipart body with several parts");
    }
    let disposition = header
        .strip_prefix("Content-Disposition:")
        .or_else(|| header.strip_prefix("content-disposition:"))
        .ok_or(SHAPE)?
        .trim();
    let mut params = disposition.split(';').map(str::trim);
    if params.next() != Some("form-data") {
        return Err(SHAPE);
    }
    let (mut field, mut filename) = (None, None);
    for p in params {
        let quoted = |v: &str| v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).map(str::to_string);
        if let Some(v) = p.strip_prefix("name=") {
            field = Some(quoted(v).ok_or(SHAPE)?);
        } else if let Some(v) = p.strip_prefix("filename=") {
            filename = Some(quoted(v).ok_or(SHAPE)?);
        } else {
            return Err(SHAPE);
        }
    }
    let field = field.ok_or(SHAPE)?;
    Ok(crate::probe::multipart_probe(&field, filename.as_deref(), content))
}
