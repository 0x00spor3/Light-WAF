// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `Probe` → `FieldRef`: lossless for corpus fields, correct for the wrapping channels,
//! and `is_in_scope` agrees with what the content modules actually read.

use waf_adversarial::{Channel, MultipartPart, Oracle, PipelineOracle, Probe};
use waf_corpus::{cases, FieldRef};

/// The `FieldRef` a probe must lend for a corpus field. Identity, except a UTF-8
/// `RawBytes`, which becomes the `RawBody` that builds the byte-identical request (both
/// go through `Request::body(bytes, content_type)` in the runner).
fn expected_field(field: FieldRef<'_>) -> String {
    match field {
        FieldRef::RawBytes { content_type, body } => match std::str::from_utf8(body) {
            Ok(body) => format!("{:?}", FieldRef::RawBody { content_type, body }),
            Err(_) => format!("{field:?}"),
        },
        other => format!("{other:?}"),
    }
}

/// Every corpus field with a text payload round-trips: the probe lends the `FieldRef`
/// the corpus runner builds from the field (up to `expected_field`).
#[test]
fn corpus_fields_round_trip() {
    let mut converted = 0;
    for case in cases::all() {
        match Probe::from_corpus_field(&case.field) {
            Ok(probe) => {
                let want = expected_field(FieldRef::from(&case.field));
                let got = probe.with_field(|f| format!("{f:?}"));
                assert_eq!(got, want, "[{}]", case.id);
                converted += 1;
            }
            Err(why) => assert!(
                why.0.starts_with("GrpcNested") || why.0.starts_with("Smuggling") || why.0.starts_with("RawBytes"),
                "[{}] unexpected rejection: {why}",
                case.id
            ),
        }
    }
    assert!(converted > 400, "only {converted} corpus fields converted");
}

const UNION: &str = "1 UNION SELECT 1,2";

/// The wrapping channels deliver the payload where the `sqli` module sees it.
#[test]
fn wrapping_channels_reach_the_sqli_module() {
    let oracle = PipelineOracle::new(1);
    let channels = [
        Channel::query("id"),
        Channel::Form { name: "q".into() },
        Channel::Json { path: vec!["a".into(), "b".into()] },
        Channel::Json { path: vec![] },
        Channel::Cookie { name: "sid".into() },
        Channel::header("X-Search"),
        Channel::referer(),
        Channel::Multipart { field: "f".into(), filename: None, value: "v".into(), part: MultipartPart::Value },
        Channel::Multipart { field: "f".into(), filename: Some("a.txt".into()), value: "v".into(), part: MultipartPart::Filename },
        Channel::Multipart { field: "f".into(), filename: None, value: "v".into(), part: MultipartPart::Name },
        Channel::Grpc,
    ];
    for channel in channels {
        assert!(channel.is_in_scope(), "{channel}");
        let e = oracle.eval(&Probe::new(channel.clone(), UNION));
        assert!(e.module_rules("sqli").contains(&"sqli-union-select"), "{channel}: {e:?}");
    }
}

/// Out-of-scope headers are exactly those the content modules do not read.
#[test]
fn out_of_scope_headers_are_not_inspected() {
    let oracle = PipelineOracle::new(3);
    for channel in [Channel::user_agent(), Channel::accept_language(), Channel::authorization()] {
        assert!(!channel.is_in_scope(), "{channel}");
        let e = oracle.eval(&Probe::new(channel.clone(), UNION));
        assert!(e.module_rules("sqli").is_empty(), "{channel}: out of scope yet sqli fired: {e:?}");
    }
    assert!(Channel::header("x-custom").is_in_scope());
    assert!(Channel::referer().is_in_scope());
    assert_eq!(Channel::header("User-Agent"), Channel::user_agent());
}
