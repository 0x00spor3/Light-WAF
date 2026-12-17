// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Lossless transport of the channel moves (fix/f1-s10-transport-guard): every probe S10
//! and X7 produce carries the intended payload to the server side, as read back by the
//! normalizer's parse-level functions (`transport::delivered_value`); the shared guard
//! (`transport::untransportable`) is what makes that hold. Seeds by id / by module; the
//! payloads come from the seed files and the corpus.

use std::collections::BTreeMap;

use waf_adversarial::cli::default_seeds_dir;
use waf_adversarial::mutator::{s10_channel, sqli_mutators, x7_channel, xss_mutators, Html, Mutator, Sql};
use waf_adversarial::prepare::prepare;
use waf_adversarial::seeds;
use waf_adversarial::transport::{delivered_value, untransportable};
use waf_adversarial::{Channel, MultipartPart, Probe};
use waf_corpus::{Harness, RECOMMENDED_SEVERITY};

/// Every payload a channel move starts from: each SQLi and XSS seed, as prepared.
fn start_payloads() -> Vec<(String, Channel, String)> {
    let mut out = Vec::new();
    let sql = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    for s in &sql.seeds {
        let p = prepare::<Sql>(s, &sql, &sqli_mutators()).subject;
        out.push((s.id.clone(), p.channel.clone(), p.payload()));
    }
    let xss = seeds::load(&default_seeds_dir(), "xss").unwrap();
    for s in &xss.seeds {
        let p = prepare::<Html>(s, &xss, &xss_mutators()).subject;
        out.push((s.id.clone(), p.channel.clone(), p.payload()));
    }
    out
}

/// The channels a channel move can target, plus the multipart `filename` (not a target
/// today, guarded all the same).
fn all_targets() -> Vec<(&'static str, Channel)> {
    let mp = |part| Channel::Multipart { field: "f".into(), filename: Some("f.txt".into()), value: "v".into(), part };
    vec![
        ("query", Channel::query("id")),
        ("json-nested", Channel::Json { path: vec!["a".into(), "b".into()] }),
        ("cookie", Channel::Cookie { name: "id".into() }),
        ("header-x", Channel::header("x-adv")),
        ("multipart-name", Channel::Multipart { field: String::new(), filename: None, value: "v".into(), part: MultipartPart::Name }),
        ("multipart-filename", mp(MultipartPart::Filename)),
        ("form", Channel::Form { name: "id".into() }),
    ]
}

/// Diagnostic (asserts nothing): which start payloads each target fails to deliver intact,
/// IGNORING the guard, and whether the guard flags them.
/// `cargo test -p waf-adversarial --test transport transport_diagnostic -- --ignored --nocapture`
#[test]
#[ignore]
fn transport_diagnostic() {
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    let mut table: BTreeMap<(&str, bool), Vec<String>> = BTreeMap::new();
    let starts = start_payloads();
    for (id, _, payload) in &starts {
        for (name, target) in all_targets() {
            let probe = Probe::new(target.clone(), payload.clone());
            let ok = matches!(delivered_value(&harness, &probe), Ok(Some(ref v)) if v == payload);
            if !ok {
                let flagged = untransportable(&target, payload).is_some();
                table.entry((name, flagged)).or_default().push(format!("{id}: {:?}", delivered_value(&harness, &probe)));
            }
        }
    }
    println!("{} start payloads x {} targets", starts.len(), all_targets().len());
    for ((target, flagged), rows) in &table {
        println!("== {target} | guard flags it: {flagged} | {} payload(s)", rows.len());
        for r in rows.iter().take(6) {
            println!("   {r}");
        }
    }
}

/// Every probe a channel move produces, on every SQLi / XSS seed it applies to.
fn moved_probes(guarded_only: bool) -> Vec<(String, &'static str, Probe)> {
    let _ = guarded_only;
    let mut out = Vec::new();
    let sql = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let s10 = s10_channel();
    for s in &sql.seeds {
        let subject = prepare::<Sql>(s, &sql, &sqli_mutators()).subject;
        for p in Mutator::<Sql>::points(&s10, &subject) {
            out.push((s.id.clone(), p.form, s10.apply(&subject, &p).to_probe()));
        }
    }
    let xss = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let x7 = x7_channel();
    for s in &xss.seeds {
        let subject = prepare::<Html>(s, &xss, &xss_mutators()).subject;
        for p in Mutator::<Html>::points(&x7, &subject) {
            out.push((s.id.clone(), p.form, x7.apply(&subject, &p).to_probe()));
        }
    }
    out
}

/// The property: every probe S10 and X7 produce delivers its payload intact. Bite:
/// removing the shared guard makes it fail (some seed payloads hold a `"`, a line break or
/// a `;`, see `transport_diagnostic`). "Intact" allows one difference: the body parsers read a
/// client-written U+FFFE as U+FFFD (FIX-CANON R1, `waf_normalizer::marker`), while the backend
/// receives the bytes unchanged.
#[test]
fn channel_moves_deliver_the_payload_intact() {
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    let probes = moved_probes(true);
    let mut lost = Vec::new();
    for (id, form, probe) in &probes {
        match delivered_value(&harness, probe) {
            Ok(Some(v)) if v == probe.payload || v == waf_normalizer::marker::scrub_str(&probe.payload) => {}
            other => lost.push(format!("{id} -> {form}: intended {:?}, delivered {other:?}", probe.payload)),
        }
    }
    assert!(probes.len() > 500, "only {} moved probes", probes.len());
    // Every target is covered, `form` (added last) included, by both grammars.
    for target in ["query", "json-nested", "cookie", "header-x", "multipart-name", "form"] {
        let n = probes.iter().filter(|(_, f, _)| *f == target).count();
        assert!(n > 50, "only {n} moves to {target}");
    }
    let to_form = |prefix: &str| probes.iter().filter(|(id, f, _)| *f == "form" && id.starts_with(prefix)).count();
    assert!(to_form("sqli") > 0 && to_form("xss") > 0, "S10 and X7 must both move to form");
    assert!(lost.is_empty(), "{} of {} moved probes lose their payload:\n{}", lost.len(), probes.len(), lost.join("\n"));
}

/// S11 only removes whitespace between a number and a keyword, so it never makes a payload
/// harder to carry: on every SQLi seed, for every S11 point and every target channel, an
/// output whose input was transportable there is transportable too, and the normalizer
/// delivers it intact.
#[test]
fn s11_outputs_stay_transportable_on_every_channel() {
    use waf_adversarial::mutator::s11_glued_keyword;
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    let sql = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let s11 = s11_glued_keyword();
    let (mut checked, mut lost) = (0, Vec::new());
    for s in &sql.seeds {
        let subject = prepare::<Sql>(s, &sql, &sqli_mutators()).subject;
        for p in Mutator::<Sql>::points(&s11, &subject) {
            let out = s11.apply(&subject, &p).payload();
            for (name, target) in all_targets() {
                if untransportable(&target, &subject.payload()).is_some() {
                    continue;
                }
                let probe = Probe::new(target.clone(), out.clone());
                match (untransportable(&target, &out), delivered_value(&harness, &probe)) {
                    (None, Ok(Some(v))) if v == out => {}
                    other => lost.push(format!("{} -> {name}: {out:?}: {other:?}", s.id)),
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 200, "only {checked} S11 outputs checked");
    assert!(lost.is_empty(), "{} of {checked} S11 outputs not carried intact:
{}", lost.len(), lost.join("
"));
}

/// The rules of the shared guard, one by one, on neutral values. The FORMAT-ONLY ones (a
/// line break in a cookie or header value) are invisible to the property test: the harness
/// builds a request struct with no HTTP line framing, so it delivers those values intact —
/// asserted below, which is why these rules need this test of their own.
#[test]
fn guard_rules_one_by_one() {
    let cookie = Channel::Cookie { name: "id".into() };
    let header = Channel::header("x-adv");
    let mp = |part| Channel::Multipart { field: "f".into(), filename: Some("f.txt".into()), value: "v".into(), part };
    let flagged = |c: &Channel, v: &str| untransportable(c, v).is_some();
    // Format-only: line breaks end the header line (cookie and header alike).
    for v in ["a\nb", "a\rb", "a\r\nb"] {
        assert!(flagged(&cookie, v), "cookie {v:?}");
        assert!(flagged(&header, v), "header {v:?}");
    }
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    for c in [&cookie, &header] {
        let delivered = delivered_value(&harness, &Probe::new(c.clone(), "a\nb"));
        assert_eq!(delivered, Ok(Some("a\nb".to_string())), "{c}: the harness was expected NOT to see the line break");
    }
    // `;` ends a cookie-pair (not a header value).
    assert!(flagged(&cookie, "a;b") && !flagged(&header, "a;b"));
    // Leading / trailing space or tab: not part of a cookie or header value.
    for v in [" a", "a ", "\ta", "a\t"] {
        assert!(flagged(&cookie, v) && flagged(&header, v), "{v:?}");
    }
    assert!(!flagged(&cookie, "a b") && !flagged(&header, "a\tb"), "inner whitespace is carried");
    // Multipart `name` / `filename`: a quote or a line break ends the quoted parameter.
    for part in [MultipartPart::Name, MultipartPart::Filename] {
        for v in ["a\"b", "a\nb", "a\rb"] {
            assert!(flagged(&mp(part), v), "{part:?} {v:?}");
        }
        assert!(!flagged(&mp(part), "a;b c"));
    }
    // The part's VALUE, the query, a JSON leaf carry anything (encoded by their format).
    for c in [mp(MultipartPart::Value), Channel::query("id"), Channel::Json { path: vec!["a".into()] }] {
        for v in ["a\"b", "a\r\nb", " a;b "] {
            assert!(!flagged(&c, v), "{c} {v:?}");
        }
    }
}

/// A representative channel of a fingerprint's channel TYPE (a baseline entry keeps the
/// type only; the parameter name does not change what a channel can carry).
fn channel_of_type(ct: &str) -> Channel {
    let mp = |part| Channel::Multipart { field: "f".into(), filename: None, value: "v".into(), part };
    match ct {
        "query" => Channel::query("id"),
        "form" => Channel::Form { name: "id".into() },
        "json" => Channel::Json { path: vec!["a".into(), "b".into()] },
        "cookie" => Channel::Cookie { name: "id".into() },
        "header" => Channel::header("x-adv"),
        "multipart-name" => mp(MultipartPart::Name),
        "multipart-filename" => mp(MultipartPart::Filename),
        "multipart-value" => mp(MultipartPart::Value),
        "grpc" => Channel::Grpc,
        "path" => Channel::Path,
        other => panic!("unknown channel type {other:?}"),
    }
}

/// Every entry of the committed SQLi baseline is transported intact on its channel type.
#[test]
fn baseline_entries_are_transported_intact() {
    use waf_adversarial::gate::{default_baseline_dir, Baseline};
    use waf_adversarial::transport::check_transported;
    let b = Baseline::load(&Baseline::path(&default_baseline_dir(), "sqli")).unwrap().expect("baseline/sqli.json");
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    let lost: Vec<String> = b
        .entries
        .iter()
        .filter_map(|e| {
            check_transported(&harness, &channel_of_type(&e.channel_type), &e.payload)
                .err()
                .map(|why| format!("{} PL{} {}: {why}", e.fingerprint, e.pl, e.channel_type))
        })
        .collect();
    assert!(lost.is_empty(), "{} of {} baseline entries are not transported intact:\n{}", lost.len(), b.entries.len(), lost.join("\n"));
}

/// Termination and determinism when the guard refuses (almost) every candidate: the SQLi
/// seed `sqli-seed-union` put on a COOKIE, searched with S1 alone (every form inserts a line
/// break: every candidate refused) and with S1 + S7 (most forms insert a line break or CR).
/// The search still ends (patience / restarts within `max_steps`), refuses without spending
/// budget, and gives the same run sequentially and on 4 threads.
#[test]
fn search_terminates_and_stays_deterministic_when_candidates_are_refused() {
    use waf_adversarial::mutator::{s1_line_comment, s7_whitespace_case};
    use waf_adversarial::search::{run_parallel, SearchConfig};
    use waf_adversarial::seeds::SeedSet;
    use waf_adversarial::{report, Oracle, PipelineOracle};
    let sql = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let mut seed = sql.seeds.iter().find(|s| s.id == "sqli-seed-union").unwrap().clone();
    seed.probe = Probe::new(Channel::Cookie { name: "id".into() }, seed.probe.payload.clone());
    seed.id = "sqli-seed-union-on-cookie".into();
    let set = SeedSet { seeds: vec![seed.clone()], skipped: Vec::new(), contexts: sql.contexts.clone() };
    let oracle = PipelineOracle::new(1);
    let oracles: [(u8, &dyn Oracle); 1] = [(1, &oracle)];
    let cfg = SearchConfig::new("sqli", 200);

    let only_s1: Vec<Box<dyn Mutator<Sql>>> = vec![Box::new(s1_line_comment())];
    let (run, panics) = run_parallel(&set, &oracles, &only_s1, &cfg, 1, 1);
    assert!(panics.is_empty());
    let r = &run.runs[0];
    assert!(r.blocked_at_origin(), "the seed must be searched");
    assert_eq!(r.evaluations, 0, "a refused candidate must not spend budget");
    assert!(r.restarts > 0, "the walk did not restart");
    assert!(r.hits().is_empty());

    let some: Vec<Box<dyn Mutator<Sql>>> = vec![Box::new(s1_line_comment()), Box::new(s7_whitespace_case())];
    let (seq, _) = run_parallel(&set, &oracles, &some, &cfg, 1, 1);
    let (par, _) = run_parallel(&set, &oracles, &some, &cfg, 1, 4);
    assert_eq!(seq.runs, par.runs, "sequential and parallel runs differ");
    assert_eq!(report::render(&seq, "t"), report::render(&par, "t"));
    for h in seq.runs[0].hits() {
        assert!(untransportable(&h.probe.channel, &h.probe.payload).is_none(), "{:?}", h.probe);
    }
}

/// Every finding of the two REFERENCE runs (`--module sqli|xss --pl all --seed 1 --budget
/// 2000`, in process) is transported intact. Long in debug: run in release,
/// `cargo test --release -p waf-adversarial --test transport reference_runs -- --ignored`.
#[test]
#[ignore]
fn reference_runs_findings_are_transported_intact() {
    use waf_adversarial::search::{run, SearchConfig};
    use waf_adversarial::transport::check_transported;
    use waf_adversarial::{finding, Oracle, PipelineOracle};
    let harness = Harness::new(1, RECOMMENDED_SEVERITY);
    let pipelines: Vec<PipelineOracle> = (1..=3).map(PipelineOracle::new).collect();
    let oracles: Vec<(u8, &dyn Oracle)> = pipelines.iter().map(|o| (o.pl(), o as &dyn Oracle)).collect();
    let mut checked = 0;
    let mut lost = Vec::new();
    let sql = seeds::load(&default_seeds_dir(), "sqli").unwrap();
    let r = run(&sql, &oracles, &sqli_mutators(), &SearchConfig::new("sqli", 2_000), 1);
    let xss = seeds::load(&default_seeds_dir(), "xss").unwrap();
    let x = run(&xss, &oracles, &xss_mutators(), &SearchConfig::new("xss", 2_000), 1);
    for f in finding::collect(&r, "real").into_iter().chain(finding::collect(&x, "real")) {
        checked += 1;
        if let Err(e) = check_transported(&harness, &f.channel, &f.payload) {
            lost.push(format!("{} {} PL{}: {e}", f.module, f.fingerprint, f.pl));
        }
    }
    println!("{checked} findings checked");
    assert!(checked > 200);
    assert!(lost.is_empty(), "{} findings not transported intact:\n{}", lost.len(), lost.join("\n"));
}
