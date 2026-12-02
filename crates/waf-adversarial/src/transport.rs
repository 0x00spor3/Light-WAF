// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Transport of a payload by an injection channel (fix/f1-s10-transport-guard).
//!
//! A channel move (S10 for SQLi, X7 for XSS) is only a mutation of the payload's POSITION
//! if the target channel can carry the payload unchanged: otherwise the server-side parser
//! reads a different value than the one intended (a `;` ends a cookie, a line break ends a
//! header line, a `"` ends the quoted `name="…"` of a multipart part), and a "bypass" found
//! there is the transport's doing, not the WAF's. Two pieces:
//!
//! - [`untransportable`]: the ONE guard both channel-move mutators apply to every target
//!   (so S10 and X7 cannot diverge), with the reason when a channel cannot carry a payload;
//! - [`delivered_value`]: the check behind it — build the real request for a probe
//!   (through the corpus harness, [`Harness::prepare`]) and read the field back with the
//!   normalizer's own parse-level functions, BEFORE its canonicalization (one percent-decoding
//!   pass for query and form, `parse_cookies_limited`, the header list, `parse_body` for JSON
//!   and multipart). The lossless-transport tests compare it with the intended payload.

use waf_core::ParsedBody;
use waf_corpus::{Harness, Prepared};
use waf_normalizer::body::{multipart_field_text, parse_body};
use waf_normalizer::url::{parse_cookies_limited, percent_decode};

use crate::probe::{Channel, MultipartPart, Probe};

/// Why `channel` cannot carry `payload` unchanged, or `None` when it can. Only the
/// channels a channel move targets need rules; the others return `None`.
///
/// - cookie value: a `;` ends the cookie-pair (RFC 6265 `cookie-string`), CR / LF end the
///   header line;
/// - header value: CR / LF end the header line;
/// - cookie and header values: leading / trailing space or tab is not part of the value
///   (RFC 9110 §5.5; the normalizer trims header values and cookie pairs);
/// - multipart part `name` / `filename`: they travel as quoted strings in the
///   `Content-Disposition` header line, so a `"` ends the quoted value and CR / LF end the
///   line.
pub fn untransportable(channel: &Channel, payload: &str) -> Option<&'static str> {
    let has = |chars: &[char]| payload.contains(chars);
    let padded = payload.starts_with([' ', '\t']) || payload.ends_with([' ', '\t']);
    match channel {
        Channel::Cookie { .. } if has(&[';']) => Some("`;` ends a cookie-pair"),
        Channel::Cookie { .. } | Channel::Header { .. } if has(&['\r', '\n']) => Some("a line break ends the header line"),
        Channel::Cookie { .. } | Channel::Header { .. } if padded => {
            Some("leading / trailing whitespace is not part of a header or cookie value")
        }
        Channel::Multipart { part: MultipartPart::Name | MultipartPart::Filename, .. } if has(&['"', '\r', '\n']) => {
            Some("a quote or a line break ends the quoted Content-Disposition parameter")
        }
        _ => None,
    }
}

/// The value the server side reads for `probe`'s field: the real request is built by the
/// corpus harness and the field is read back with the normalizer's parse-level functions,
/// before any canonicalization. `Err` when the request is rejected or does not parse, or
/// when the field is not where the channel put it. `Ok(None)` for a channel this check does
/// not model (raw channels, the path, gRPC): channel moves never target them.
pub fn delivered_value(harness: &Harness, probe: &Probe) -> Result<Option<String>, String> {
    let ctx = probe.with_field(|field| match harness.prepare(field) {
        Prepared::Ready(ctx) => Ok(ctx),
        Prepared::Rejected(o) | Prepared::NormalizationFailed(o) => Err(format!("request refused: {:?}", o.matched_rules)),
    })?;
    let header = |name: &str| ctx.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
    let body = || {
        let ct = header("content-type");
        parse_body(ct, &ctx.body, &harness.config().limits).map_err(|e| format!("body does not parse: {e:?}"))
    };
    // `k=v&…` → the value of `name`, one percent-decoding pass (`+` is a space).
    let pair_value = |raw: &str, name: &str| -> Result<String, String> {
        raw.split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| percent_decode(k, true).0 == name)
            .map(|(_, v)| percent_decode(v, true).0)
            .ok_or_else(|| format!("no parameter {name:?} in {raw:?}"))
    };
    let value = match &probe.channel {
        Channel::Query { name } => pair_value(ctx.query.as_deref().unwrap_or(""), name)?,
        Channel::Form { name } => pair_value(&String::from_utf8_lossy(&ctx.body), name)?,
        Channel::Cookie { name } => {
            let raw = header("cookie").ok_or("no Cookie header")?;
            let pairs = parse_cookies_limited(raw, usize::MAX).map_err(|e| format!("cookie does not parse: {e:?}"))?;
            match pairs.as_slice() {
                [(k, v)] if k == name => v.clone(),
                other => return Err(format!("cookie header parses as {other:?}")),
            }
        }
        Channel::Header { name } => {
            let values: Vec<&str> =
                ctx.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()).collect();
            match values.as_slice() {
                [v] => v.to_string(),
                other => return Err(format!("header {name:?} parses as {other:?}")),
            }
        }
        Channel::Json { .. } => match body()? {
            ParsedBody::JsonFlattened(pairs) => match pairs.as_slice() {
                [(_, v)] => v.clone(),
                other => return Err(format!("JSON body flattens to {other:?}")),
            },
            other => return Err(format!("JSON body parses as {other:?}")),
        },
        Channel::Multipart { part, .. } => match body()? {
            ParsedBody::Multipart(fields) => match fields.as_slice() {
                [f] => match part {
                    MultipartPart::Name => f.name.clone(),
                    MultipartPart::Filename => f.filename.clone().ok_or("no filename")?,
                    MultipartPart::Value => multipart_field_text(f).ok_or("no text content")?.into_owned(),
                },
                other => return Err(format!("multipart body parses as {} part(s)", other.len())),
            },
            other => return Err(format!("multipart body parses as {other:?}")),
        },
        _ => return Ok(None),
    };
    Ok(Some(value))
}

/// The lossless-transport check of one (channel, payload): the guard accepts it, and the
/// real request carries it intact ([`delivered_value`]; a channel the check does not model
/// — raw channels, the path, gRPC — passes on the guard alone). `Err` says why not.
pub fn check_transported(harness: &Harness, channel: &Channel, payload: &str) -> Result<(), String> {
    if let Some(why) = untransportable(channel, payload) {
        return Err(format!("{channel}: {why}"));
    }
    match delivered_value(harness, &Probe::new(channel.clone(), payload)) {
        Ok(Some(v)) if v == payload => Ok(()),
        Ok(None) => Ok(()),
        Ok(Some(v)) => Err(format!("{channel}: delivered {v:?} instead of {payload:?}")),
        Err(e) => Err(format!("{channel}: {e}")),
    }
}
