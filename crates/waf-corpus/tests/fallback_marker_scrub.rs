// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Permanent guard of FIX-CANON R1: the inspected text holds no U+FFFE but the framing markers
//! the multipart fallback writes (`waf_normalizer::marker`).
//!
//! The rules read U+FFFE as the end of a value and the `xss-event-handler` attribute walk stops
//! at it, so a client able to write one would stop the walk in front of a handler. Every
//! surface the content modules read is tried with every encoding the normalizer decodes. Each
//! request is compared with a control that has a plain `Z` where the encoded U+FFFE is: the
//! number of U+FFFE in what the modules read (`waf_detection::inspected_values`) must be the
//! same, which is 0 except in the fallback text, where it is the markers of the framing.
//!
//! Anti-vacuity: every encoding must show up decoded (as the U+FFFD it is scrubbed to)
//! somewhere, so a payload that no decoder reached cannot pass for a scrubbed one. Bite
//! (checked by hand, FIX-CANON.md): removing the scrub from one producer fails the test and
//! names the surface and the encoding.

use waf_core::testkit::Request;
use waf_core::{LimitsConfig, RequestContext};
use waf_normalizer::Normalizer;

const MARKER: char = '\u{FFFE}';

/// How a U+FFFE is written on the wire. `fragment` is spliced between `a` and `b`, except
/// for `Base64`, which is the whole value (a base64 blob is decoded only when it is one).
#[derive(Clone, Copy, Debug)]
enum Enc {
    Raw,
    Percent,
    DoublePercent,
    EntityDec,
    EntityHex,
    JsonEscape,
    Base64,
    /// UTF-16LE bytes of `a` U+FFFE `b`: the normalizer does not decode UTF-16, it drops NUL.
    Utf16Le,
    /// `EF 00 BF 00 BE`: dropping NUL joins the bytes into a U+FFFE.
    NulSplit,
}

const TEXT_ENCODINGS: &[Enc] =
    &[Enc::Raw, Enc::Percent, Enc::DoublePercent, Enc::EntityDec, Enc::EntityHex, Enc::Base64];

fn base64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &b)| n | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The value as bytes: the payload, or the control, a `Z` written in the SAME encoding, so it
/// goes through the same decoders and the same derived copies (an entity-decoded copy of the
/// fallback text carries the framing markers too).
fn value(enc: Enc, control: bool) -> Vec<u8> {
    let frag: &str = match (enc, control) {
        (Enc::Raw, false) => "\u{FFFE}",
        (Enc::Raw, true) => "Z",
        (Enc::Percent, false) => "%EF%BF%BE",
        (Enc::Percent, true) => "%5A",
        (Enc::DoublePercent, false) => "%25EF%25BF%25BE",
        (Enc::DoublePercent, true) => "%255A",
        (Enc::EntityDec, false) => "&#65534;",
        (Enc::EntityDec, true) => "&#90;",
        (Enc::EntityHex, false) => "&#xFFFE;",
        (Enc::EntityHex, true) => "&#x5A;",
        (Enc::JsonEscape, false) => "\\uFFFE",
        (Enc::JsonEscape, true) => "\\u005A",
        (Enc::Base64, _) => {
            let text = format!("<b>hello there {} general text</b>", if control { "Z" } else { "\u{FFFE}" });
            return base64(text.as_bytes()).into_bytes();
        }
        (Enc::Utf16Le, _) => {
            let text = if control { "aZb" } else { "a\u{FFFE}b" };
            return text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        }
        (Enc::NulSplit, _) => {
            return if control { b"a\0Z\0b".to_vec() } else { b"a\xEF\0\xBF\0\xBEb".to_vec() };
        }
    };
    format!("a{frag}b").into_bytes()
}

fn text(enc: Enc, control: bool) -> String {
    String::from_utf8(value(enc, control)).expect("text encoding")
}

/// One surface: its name, the encodings that apply to it, and how to build the request.
struct Surface {
    name: &'static str,
    encodings: &'static [Enc],
    build: fn(Enc, bool) -> RequestContext,
}

fn multipart(boundary_in_header: &str, part: &[u8]) -> RequestContext {
    let mut body = b"--B\r\n".to_vec();
    body.extend_from_slice(part);
    body.extend_from_slice(b"\r\n--B--\r\n");
    Request::new().body(body, &format!("multipart/form-data; boundary={boundary_in_header}")).build()
}

fn surfaces() -> Vec<Surface> {
    const JSON: &[Enc] =
        &[Enc::Raw, Enc::JsonEscape, Enc::Percent, Enc::DoublePercent, Enc::EntityDec, Enc::EntityHex, Enc::Base64];
    const RAW_BODY: &[Enc] = &[
        Enc::Raw, Enc::Percent, Enc::DoublePercent, Enc::EntityDec, Enc::EntityHex, Enc::Base64, Enc::Utf16Le,
        Enc::NulSplit,
    ];
    vec![
        Surface { name: "path", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().path(&format!("/x/{}", text(e, c))).build() },
        Surface { name: "query-value", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().raw_query(&format!("q={}", text(e, c))).build() },
        Surface { name: "query-name", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().raw_query(&format!("{}=1", text(e, c))).build() },
        Surface { name: "cookie-value", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().cookie_header(&format!("s={}", text(e, c))).build() },
        Surface { name: "cookie-name", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().cookie_header(&format!("{}=1", text(e, c))).build() },
        Surface { name: "header-value", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().header("x-data", &text(e, c)).build() },
        Surface { name: "referer", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().header("referer", &text(e, c)).build() },
        Surface { name: "form-value", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().form_body(&format!("q={}", text(e, c))).build() },
        Surface { name: "form-name", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().form_body(&format!("{}=1", text(e, c))).build() },
        Surface { name: "json-leaf", encodings: JSON, build: |e, c| Request::new().json_body(&format!("{{\"q\":\"{}\"}}", text(e, c))).build() },
        Surface { name: "json-key", encodings: JSON, build: |e, c| Request::new().json_body(&format!("{{\"{}\":\"1\"}}", text(e, c))).build() },
        Surface { name: "json-nested-leaf", encodings: JSON, build: |e, c| Request::new().json_body(&format!("{{\"a\":[{{\"q\":\"{}\"}}]}}", text(e, c))).build() },
        Surface {
            name: "multipart-value",
            encodings: TEXT_ENCODINGS,
            build: |e, c| multipart("B", format!("Content-Disposition: form-data; name=\"q\"\r\n\r\n{}", text(e, c)).as_bytes()),
        },
        Surface {
            name: "multipart-name",
            encodings: TEXT_ENCODINGS,
            build: |e, c| multipart("B", format!("Content-Disposition: form-data; name=\"{}\"\r\n\r\n1", text(e, c)).as_bytes()),
        },
        Surface {
            name: "multipart-filename",
            encodings: TEXT_ENCODINGS,
            build: |e, c| multipart("B", format!("Content-Disposition: form-data; name=\"f\"; filename=\"{}\"\r\n\r\nhello", text(e, c)).as_bytes()),
        },
        Surface {
            name: "multipart-fallback",
            encodings: TEXT_ENCODINGS,
            build: |e, c| multipart("Z", format!("Content-Disposition: form-data; name=\"q\"\r\n\r\n{}", text(e, c)).as_bytes()),
        },
        Surface {
            name: "multipart-fallback-lf",
            encodings: TEXT_ENCODINGS,
            build: |e, c| {
                let body = format!("--B\nContent-Disposition: form-data; name=\"q\"\n\n{}\n--B--\n", text(e, c));
                Request::new().body(body.into_bytes(), "multipart/form-data; boundary=B").build()
            },
        },
        Surface { name: "raw-body-text", encodings: RAW_BODY, build: |e, c| Request::new().body(value(e, c), "text/plain").build() },
        Surface { name: "raw-body-graphql", encodings: TEXT_ENCODINGS, build: |e, c| Request::new().body(value(e, c), "application/graphql").build() },
    ]
}

/// Normalize, then count (U+FFFE, U+FFFD) in what the modules read.
fn counts(mut ctx: RequestContext) -> (usize, usize) {
    Normalizer::new(&LimitsConfig::default()).normalize(&mut ctx).expect("normalizes");
    let values = waf_detection::inspected_values(&ctx);
    let n = |c: char| values.iter().map(|v| v.matches(c).count()).sum();
    (n(MARKER), n('\u{FFFD}'))
}

#[test]
fn no_inspected_value_holds_a_u_fffe_the_fallback_did_not_write() {
    let mut leaks = Vec::new();
    let mut decoded_somewhere: Vec<String> = Vec::new();
    let mut runs = 0;
    for s in surfaces() {
        for &enc in s.encodings {
            let ((markers, fffd), (expected, fffd_control)) = (counts((s.build)(enc, false)), counts((s.build)(enc, true)));
            runs += 1;
            if markers != expected {
                leaks.push(format!("{} × {enc:?}: {markers} U+FFFE inspected, {expected} written by the fallback", s.name));
            }
            if fffd > fffd_control {
                decoded_somewhere.push(format!("{enc:?}"));
            }
        }
    }
    assert!(runs >= 119, "too few surface × encoding runs: {runs}");
    assert!(leaks.is_empty(), "U+FFFE reached the inspected text:\n{}", leaks.join("\n"));
    let all = [
        Enc::Raw, Enc::Percent, Enc::DoublePercent, Enc::EntityDec, Enc::EntityHex, Enc::JsonEscape, Enc::Base64,
        Enc::NulSplit,
    ];
    let unreached: Vec<String> =
        all.iter().map(|e| format!("{e:?}")).filter(|e| !decoded_somewhere.contains(e)).collect();
    assert!(unreached.is_empty(), "encodings no decoder reached (the guard would be vacuous for them): {unreached:?}");
}

/// The fallback text does write markers, and only between its lines: one per framing line
/// break of the malformed body below (runs collapsed), none in the value.
#[test]
fn the_fallback_writes_its_markers() {
    let body = b"--B\nContent-Disposition: form-data; name=\"q\"\n\nhello\n--B--\n".to_vec();
    let ctx = Request::new().body(body, "multipart/form-data; boundary=B").build();
    assert_eq!(counts(ctx).0, 4, "markers of the fallback text");
}
