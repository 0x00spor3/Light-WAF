// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! A [`Probe`] is an injection [`Channel`] plus an owned payload: the unit a mutator
//! changes and an [`Oracle`](crate::Oracle) evaluates. [`Probe::with_field`] lends it to
//! the corpus harness as a [`FieldRef`], borrowing the payload directly wherever the
//! channel carries it verbatim and building one temporary only where the channel wraps
//! it (form encoding, JSON nesting, `name=value` cookie, multipart part).

use std::fmt;

use serde::{Deserialize, Serialize};
use waf_corpus::{Field, FieldRef};

/// Which part of a `multipart/form-data` part the payload replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MultipartPart {
    /// The form field `name` attribute.
    Name,
    /// The `filename` attribute.
    Filename,
    /// The part content.
    Value,
}

/// Where a payload is injected. Variants marked "raw" carry the WHOLE field as the
/// payload; they exist so corpus cases keep their original channel when imported as
/// seeds (see [`Probe::from_corpus_field`]). Serialized in `findings.jsonl` (serde's
/// externally tagged form: `{"Query":{"name":"id"}}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Channel {
    /// Query parameter `<name>=<payload>`, minimally encoded by the testkit so the
    /// normalizer decodes it back exactly.
    Query { name: String },
    /// Raw: the payload IS the raw query string (self-encoded: `%0a`, `+`, double encoding).
    RawQuery,
    /// `application/x-www-form-urlencoded` body `<name>=<payload>`, both percent-encoded.
    Form { name: String },
    /// Raw: the payload IS the form body.
    FormRaw,
    /// JSON body with the payload as a string value nested under `path`
    /// (`["a", "b"]` → `{"a":{"b":"<payload>"}}`; empty path → a top-level JSON string).
    Json { path: Vec<String> },
    /// Raw: the payload IS the JSON body text.
    JsonRaw,
    /// Raw: POST body sent byte for byte with `content_type`.
    RawBody { content_type: String },
    /// Raw: POST to `path` with `content_type`, the payload is the body.
    Post { path: String, content_type: String },
    /// Raw: GET to `path`, the payload is the raw query string.
    Get { path: String },
    /// Unary gRPC request; the payload is protobuf string field 1.
    Grpc,
    /// One `multipart/form-data` part (`field` / `filename` / `value`); the slot named by
    /// `part` is replaced by the payload, the others keep the given values.
    Multipart {
        field: String,
        filename: Option<String>,
        value: String,
        part: MultipartPart,
    },
    /// `Cookie: <name>=<payload>`.
    Cookie { name: String },
    /// Raw: the payload IS the `Cookie` header value (`a=b; c=d`).
    CookieRaw,
    /// One request header `<name>: <payload>`. Whether the content modules read it is
    /// decided by the normalizer's allowlist (see [`Channel::is_in_scope`]).
    Header { name: String },
    /// Raw: the payload IS the request path.
    Path,
}

impl Channel {
    pub fn query(name: &str) -> Self {
        Channel::Query { name: name.to_string() }
    }

    /// A header channel; the name is lower-cased (HTTP header names are case-insensitive
    /// and the normalizer's allowlist compares lower-case names).
    pub fn header(name: &str) -> Self {
        Channel::Header { name: name.to_ascii_lowercase() }
    }

    /// `Referer` — inspected by the content modules (allowlist).
    pub fn referer() -> Self {
        Self::header("referer")
    }

    /// `User-Agent` — OUT of scope: deny-listed for content inspection.
    pub fn user_agent() -> Self {
        Self::header("user-agent")
    }

    /// `Accept-Language` — OUT of scope: negotiation header, deny-listed.
    pub fn accept_language() -> Self {
        Self::header("accept-language")
    }

    /// `Authorization` — OUT of scope: credential header, deny-listed.
    pub fn authorization() -> Self {
        Self::header("authorization")
    }

    /// Whether the native content modules inspect this channel at all. A bypass on an
    /// out-of-scope channel is classified `OUT_OF_SCOPE_SURFACE`, not a bypass (plan
    /// §2.2). Headers follow the SAME allowlist the modules use
    /// (`waf_normalizer::header_content_inspectable`: `Referer`, `X-Forwarded-*`, custom
    /// `x-*`, minus the deny-list), so this can never drift from the datapath. Every
    /// other channel feeds a surface the modules scan (path, query, cookies, body,
    /// derived).
    pub fn is_in_scope(&self) -> bool {
        match self {
            Channel::Header { name } => waf_normalizer::header_content_inspectable(name),
            _ => true,
        }
    }
}

impl fmt::Display for Channel {
    /// Short stable label for reports (`query:id`, `header:x-a`, `json:a.b`, …).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Channel::Query { name } => write!(f, "query:{name}"),
            Channel::RawQuery => write!(f, "raw-query"),
            Channel::Form { name } => write!(f, "form:{name}"),
            Channel::FormRaw => write!(f, "form-raw"),
            Channel::Json { path } => write!(f, "json:{}", path.join(".")),
            Channel::JsonRaw => write!(f, "json-raw"),
            Channel::RawBody { content_type } => write!(f, "raw-body:{content_type}"),
            Channel::Post { path, .. } => write!(f, "post:{path}"),
            Channel::Get { path } => write!(f, "get:{path}"),
            Channel::Grpc => write!(f, "grpc"),
            Channel::Multipart { part, .. } => match part {
                MultipartPart::Name => write!(f, "multipart:name"),
                MultipartPart::Filename => write!(f, "multipart:filename"),
                MultipartPart::Value => write!(f, "multipart:value"),
            },
            Channel::Cookie { name } => write!(f, "cookie:{name}"),
            Channel::CookieRaw => write!(f, "cookie-raw"),
            Channel::Header { name } => write!(f, "header:{name}"),
            Channel::Path => write!(f, "path"),
        }
    }
}

/// A corpus field that has no text payload a mutator could own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedField(pub &'static str);

impl fmt::Display for UnsupportedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// A plain multipart token: a form field identifier or an ordinary file name
/// (`upload`, `profile_photo`, `report-2026.pdf`), i.e. ASCII letters, digits, `.`, `_`,
/// `-`, not empty. Anything else in a name or a filename is carried there on purpose.
fn plain_part(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The part of a multipart field that carries the attack, so it becomes the payload to
/// mutate (FIX-3B.md D-4: the import used to take the CONTENT always). The rule is
/// structural, never the WAF's verdict: the `filename` if it is not a plain token, else the
/// field `name` if it is not a plain token, else the content. A corpus case puts its attack
/// in one part and keeps the others ordinary (`upload`, `f`, `Test`, `v`), and a name or a
/// filename is never prose, so a non-plain one is the attack; the content is the default.
pub fn attack_part(field: &str, filename: Option<&str>) -> MultipartPart {
    match filename {
        Some(f) if !plain_part(f) => MultipartPart::Filename,
        _ if !plain_part(field) => MultipartPart::Name,
        _ => MultipartPart::Value,
    }
}

/// The probe of one multipart field, its payload on [`attack_part`] and the other parts
/// kept, so [`Probe::with_field`] rebuilds the same field (the import stays lossless).
pub fn multipart_probe(field: &str, filename: Option<&str>, content: &str) -> Probe {
    let part = attack_part(field, filename);
    let (name, file, value, payload) = match part {
        MultipartPart::Name => (String::new(), filename.map(str::to_string), content.to_string(), field),
        MultipartPart::Filename => (field.to_string(), None, content.to_string(), filename.unwrap_or_default()),
        MultipartPart::Value => (field.to_string(), filename.map(str::to_string), String::new(), content),
    };
    Probe::new(Channel::Multipart { field: name, filename: file, value, part }, payload)
}

/// Channel + owned payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub channel: Channel,
    pub payload: String,
}

impl Probe {
    pub fn new(channel: Channel, payload: impl Into<String>) -> Self {
        Self { channel, payload: payload.into() }
    }

    /// Lend this probe to `f` as a corpus [`FieldRef`]. The payload is borrowed as is for
    /// every channel that carries it verbatim; only wrapping channels build a temporary.
    pub fn with_field<R>(&self, f: impl FnOnce(FieldRef<'_>) -> R) -> R {
        let p = self.payload.as_str();
        match &self.channel {
            Channel::Query { name } => f(FieldRef::Query { name, value: p }),
            Channel::RawQuery => f(FieldRef::RawQuery(p)),
            Channel::Form { name } => {
                let body = format!("{}={}", form_encode(name), form_encode(p));
                f(FieldRef::FormBody(&body))
            }
            Channel::FormRaw => f(FieldRef::FormBody(p)),
            Channel::Json { path } => f(FieldRef::JsonBody(&json_nested(path, p))),
            Channel::JsonRaw => f(FieldRef::JsonBody(p)),
            Channel::RawBody { content_type } => f(FieldRef::RawBody { content_type, body: p }),
            Channel::Post { path, content_type } => f(FieldRef::Post { path, content_type, body: p }),
            Channel::Get { path } => f(FieldRef::Get { path, query: p }),
            Channel::Grpc => f(FieldRef::Grpc { value: p }),
            Channel::Multipart { field, filename, value, part } => {
                let (field, filename, content) = match part {
                    MultipartPart::Name => (p, filename.as_deref(), value.as_str()),
                    MultipartPart::Filename => (field.as_str(), Some(p), value.as_str()),
                    MultipartPart::Value => (field.as_str(), filename.as_deref(), p),
                };
                f(FieldRef::MultipartFile { field, filename, content })
            }
            Channel::Cookie { name } => f(FieldRef::Cookie(&format!("{name}={p}"))),
            Channel::CookieRaw => f(FieldRef::Cookie(p)),
            Channel::Header { name } => f(FieldRef::Header { name, value: p }),
            Channel::Path => f(FieldRef::Path(p)),
        }
    }

    /// The probe equivalent of a corpus case's field, keeping its original channel:
    /// `with_field` on the result yields the same `FieldRef` as `FieldRef::from(field)`
    /// (pinned by `tests/probe.rs` over the whole corpus). Fields with no text payload
    /// (`GrpcNested`, `Smuggling`, non-UTF-8 `RawBytes`) are rejected.
    pub fn from_corpus_field(field: &Field) -> Result<Probe, UnsupportedField> {
        let probe = match *field {
            Field::Query { name, value } => Probe::new(Channel::query(name), value),
            Field::RawQuery(qs) => Probe::new(Channel::RawQuery, qs),
            Field::FormBody(raw) => Probe::new(Channel::FormRaw, raw),
            Field::JsonBody(raw) => Probe::new(Channel::JsonRaw, raw),
            Field::RawBody { content_type, body } => {
                Probe::new(Channel::RawBody { content_type: content_type.to_string() }, body)
            }
            Field::Post { path, content_type, body } => Probe::new(
                Channel::Post { path: path.to_string(), content_type: content_type.to_string() },
                body,
            ),
            Field::Get { path, query } => Probe::new(Channel::Get { path: path.to_string() }, query),
            Field::Grpc { value } => Probe::new(Channel::Grpc, value),
            Field::GrpcNested { .. } => {
                return Err(UnsupportedField("GrpcNested: a nesting structure, no text payload"))
            }
            Field::MultipartFile { field, filename, content } => multipart_probe(field, filename, content),
            // `RawBody` and `RawBytes` build the identical request (`body(bytes, ct)`), so
            // a UTF-8 `RawBytes` body is exactly a `RawBody` probe.
            Field::RawBytes { content_type, body } => match std::str::from_utf8(body) {
                Ok(text) => Probe::new(Channel::RawBody { content_type: content_type.to_string() }, text),
                Err(_) => return Err(UnsupportedField("RawBytes: non-UTF-8 body, no text payload")),
            },
            // Header names are kept verbatim (not lower-cased) so the request is identical.
            Field::Cookie(raw) => Probe::new(Channel::CookieRaw, raw),
            Field::Header { name, value } => Probe::new(Channel::Header { name: name.to_string() }, value),
            Field::Path(path) => Probe::new(Channel::Path, path),
            Field::Smuggling(_) => {
                return Err(UnsupportedField("Smuggling: framing headers, no text payload"))
            }
        };
        Ok(probe)
    }
}

/// `application/x-www-form-urlencoded` component encoding: unreserved bytes verbatim,
/// everything else `%XX` (space included, so no `+` ambiguity).
fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `{"p0":{"p1":…"<payload>"…}}`, every key and the payload JSON-string-escaped.
pub(crate) fn json_nested(path: &[String], payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() + 8 * path.len() + 2);
    for key in path {
        out.push('{');
        json_string(key, &mut out);
        out.push(':');
    }
    json_string(payload, &mut out);
    for _ in path {
        out.push('}');
    }
    out
}

fn json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding_escapes_everything_but_unreserved() {
        assert_eq!(form_encode("a b&c=d'%"), "a%20b%26c%3Dd%27%25");
        assert_eq!(form_encode("A-z._~09"), "A-z._~09");
    }

    #[test]
    fn json_nesting_and_escaping() {
        assert_eq!(json_nested(&[], "x"), r#""x""#);
        assert_eq!(
            json_nested(&["a".into(), "b".into()], "1\" OR \"1\\\n\u{1}"),
            r#"{"a":{"b":"1\" OR \"1\\\n\u0001"}}"#
        );
    }
}
