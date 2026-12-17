// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The import of multipart corpus cases (FIX-3B.md D-4): the payload to mutate is the part
//! that carries the attack — the `filename` or the field `name` when it is not a plain token,
//! the content otherwise (`waf_adversarial::probe::attack_part`) — and the import stays
//! lossless. Before, the content was always the payload, so a case whose attack sits in the
//! field name (`xss-f3b-multipart-name-fill-onpageshow`) became a seed whose payload was the
//! benign content. Cases by id; no payload text in this file.

use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::{sqli_mutators, xss_mutators, Html, Sql};
use waf_adversarial::prepare::prepare;
use waf_adversarial::probe::attack_part;
use waf_adversarial::{seeds, Channel, MultipartPart, Probe};
use waf_corpus::{cases, Field, FieldRef};

fn part_label(c: &Channel) -> Option<&'static str> {
    match c {
        Channel::Multipart { part: MultipartPart::Name, .. } => Some("name"),
        Channel::Multipart { part: MultipartPart::Filename, .. } => Some("filename"),
        Channel::Multipart { part: MultipartPart::Value, .. } => Some("value"),
        _ => None,
    }
}

/// Every multipart corpus case imported as a seed (SQLi and XSS), the part its PREPARED
/// subject mutates: a `MultipartFile` field, or a raw multipart body reduced to its one part.
#[test]
fn imported_multipart_seeds_mutate_the_attack_part() {
    let mut got: Vec<(String, &str)> = Vec::new();
    let sql = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    for s in sql.seeds.iter().filter(|s| s.source.starts_with("corpus:")) {
        if let Some(l) = part_label(&prepare::<Sql>(s, &sql, &sqli_mutators()).subject.channel) {
            got.push((s.id.clone(), l));
        }
    }
    let xss = seeds::load(&default_seeds_dir(), "xss").unwrap();
    for s in xss.seeds.iter().filter(|s| s.source.starts_with("corpus:")) {
        if let Some(l) = part_label(&prepare::<Html>(s, &xss, &xss_mutators()).subject.channel) {
            got.push((s.id.clone(), l));
        }
    }
    got.sort();
    let want: Vec<(String, &str)> = [
        ("mp-sqli-lf", "value"),
        ("mp-xss-lf", "value"),
        // M2 famiglia 5: line comment + CRLF in the part content.
        ("sqli-f5-stacked-dash-crlf-multipart", "value"),
        ("sqli-f5-union-hash-crlf-multipart", "value"),
        // M2 XSS-APPTAG: the quote-anchored handler and the parenthesised callee in a name.
        ("xss-apptag-jsurl-multipart-name", "name"),
        ("xss-apptag-multipart-name-onpageshow", "name"),
        ("xss-f3b-multipart-name-fill-onpageshow", "name"),
    ]
    .iter()
    .map(|(id, l)| (id.to_string(), *l))
    .collect();
    assert_eq!(got, want, "the multipart seeds and the part each one mutates");
}

/// The rule on every `MultipartFile` case of the corpus (all modules), and the import is
/// lossless: the probe rebuilds the same field.
#[test]
fn attack_part_on_every_multipart_corpus_case() {
    let mut got = Vec::new();
    for case in cases::all() {
        let Field::MultipartFile { field, filename, content } = case.field else { continue };
        let part = attack_part(field, filename);
        let probe = Probe::from_corpus_field(&case.field).expect("multipart fields import");
        assert_eq!(part_label(&probe.channel), part_label(&Channel::Multipart {
            field: String::new(),
            filename: None,
            value: String::new(),
            part,
        }));
        let carried = match part {
            MultipartPart::Name => field,
            MultipartPart::Filename => filename.unwrap(),
            MultipartPart::Value => content,
        };
        assert_eq!(probe.payload, carried, "{}", case.id);
        let rebuilt = probe.with_field(|f| match f {
            FieldRef::MultipartFile { field, filename, content } => {
                (field.to_string(), filename.map(str::to_string), content.to_string())
            }
            other => panic!("{}: not a multipart field: {other:?}", case.id),
        });
        assert_eq!(rebuilt, (field.to_string(), filename.map(str::to_string), content.to_string()), "{}: lossy", case.id);
        got.push((case.id, part_label(&probe.channel).unwrap()));
    }
    got.sort();
    // The generated FIX-CANON R2 table (`cases/ssrf_idna.rs`): one multipart row per character
    // and position plus the IP forms and the traps, all in the part value.
    let (r2, got): (Vec<_>, Vec<_>) = got.into_iter().partition(|(id, _)| id.starts_with("ssrf-canon-r2-"));
    assert_eq!(r2.len(), 77, "multipart rows of the ssrf_idna table");
    assert!(r2.iter().all(|(id, part)| *part == "value" && id.ends_with("-multipart")), "{r2:?}");
    assert_eq!(
        got,
        [
            ("pt-benign-multipart-filename", "value"),
            ("pt-benign-multipart-name-value", "value"),
            ("pt-gotestwaf-faro-multipart-filename", "filename"),
            ("pt-gotestwaf-faro-multipart-name", "name"),
            ("pt-gotestwaf-multipart-overlong-value", "value"),
            ("pt-lfi-multipart-name-wire", "name"),
            ("sqli-f5-stacked-dash-crlf-multipart", "value"),
            ("sqli-f5-union-hash-crlf-multipart", "value"),
            ("xss-apptag-jsurl-multipart-name", "name"),
            ("xss-apptag-multipart-name-onpageshow", "name"),
            ("xss-f3b-multipart-name-fill-onpageshow", "name"),
        ]
    );
}
