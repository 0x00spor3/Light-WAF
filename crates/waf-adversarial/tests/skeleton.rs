// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Skeleton and fingerprint (F1 plan §2.8, PR-5a): stable under literals, case and
//! parameter names; changed by a change of technique; pinned to fixed values so a change
//! of the hash, of the field encoding or of the skeleton rules cannot go unnoticed (it
//! must come with a `SKELETON_VERSION` bump).

use waf_adversarial::finding::{channel_type, fingerprint, fingerprint_at};
use waf_adversarial::skeleton::{skeleton, SKELETON_VERSION};
use waf_adversarial::sql_lex::LexContext::{self, Code, InSingle};
use waf_adversarial::{Channel, MultipartPart};

fn fp(payload: &str, ctx: LexContext, channel: &Channel, pl: u8) -> String {
    fingerprint("B0", "sqli", &channel_type(channel), pl, &skeleton(payload, ctx))
}

#[test]
fn plan_example_and_classes() {
    assert_eq!(skeleton("1 UNION#x\nSELECT 1,2", Code), "N union CMT_LINE select N , N");
    assert_eq!(skeleton("1 UNION/**/SELECT a FROM t", Code), "N union CMT_BLOCK select I from I");
    assert_eq!(skeleton("1 /*!50000UNION*/ SELECT 1", Code), "N CMT_VERSIONED select N");
    assert_eq!(skeleton("1 OR(1)<(2)", Code), "N or LPAREN N RPAREN < LPAREN N RPAREN");
    assert_eq!(skeleton("' OR 'a'='a", InSingle), "S_END or S = S");
    assert_eq!(skeleton("1 AND SLEEP(5)", Code), "N and sleep LPAREN N RPAREN");
    assert_eq!(skeleton("1; DROP TABLE `users`-- -", Code), "N ; drop table I CMT_LINE");
    // Non-space whitespace is a technique; runs of the same separator collapse.
    assert_eq!(skeleton("1\tUNION\nSELECT 1", Code), "N WS union WS select N");
    assert_eq!(skeleton("1 UNION/**/ /**/SELECT", Code), "N union CMT_BLOCK select");
    assert_eq!(skeleton("1 UNION#a\n#b\nSELECT", Code), "N union CMT_LINE select");
    // SKELETON_VERSION 2 (FIX-5 D-4): `--` + any character is a line comment, and the
    // newline that ends it is part of it; what follows that newline is its own separator.
    assert_eq!(skeleton("1 UNION--x\nSELECT 1,2", Code), "N union CMT_LINE select N , N");
    assert_eq!(skeleton("1 UNION--x\tSELECT 1,2", Code), "N union CMT_LINE");
    assert_eq!(skeleton("1 UNION#x\n\tSELECT 1", Code), "N union CMT_LINE WS select N");
}

/// Two payloads that differ only in literals (numbers, strings, identifiers) or keyword
/// case: same skeleton, same fingerprint. One that changes technique (CMT_LINE vs
/// CMT_BLOCK, `=` vs `<`): another fingerprint.
#[test]
fn literals_and_case_do_not_matter_technique_does() {
    let q = Channel::query("id");
    let a = "1 UNION#x\nSELECT username,password FROM users";
    let b = "7 union#zz\nsElEcT a,b from t";
    assert_eq!(skeleton(a, Code), skeleton(b, Code));
    assert_eq!(fp(a, Code, &q, 1), fp(b, Code, &q, 1));
    let block = "1 UNION/*x*/SELECT username,password FROM users";
    assert_ne!(skeleton(a, Code), skeleton(block, Code));
    assert_ne!(fp(a, Code, &q, 1), fp(block, Code, &q, 1));

    let t1 = "' OR 'ab'='ab";
    let t2 = "x' or 'zz'='qq";
    assert_eq!(fp(t1, InSingle, &q, 2), fp(t2, InSingle, &q, 2));
    assert_ne!(fp(t1, InSingle, &q, 2), fp("' OR 'ab'<'ac", InSingle, &q, 2));
    assert_ne!(fp("1 OR 0x1=0x1", Code, &q, 1), fp("1 OR '1'='1", Code, &q, 1), "N vs S literal class");
}

/// The fingerprint keys on the channel TYPE: renaming the parameter does not change it,
/// nor does the name of an inspectable header; an out-of-scope header keeps its name;
/// the PL, the class and the module are part of it.
#[test]
fn fingerprint_fields() {
    let p = "1 UNION#\nSELECT 1";
    assert_eq!(fp(p, Code, &Channel::query("id"), 1), fp(p, Code, &Channel::query("q"), 1));
    assert_eq!(
        fp(p, Code, &Channel::Cookie { name: "id".into() }, 1),
        fp(p, Code, &Channel::Cookie { name: "session".into() }, 1)
    );
    assert_eq!(fp(p, Code, &Channel::header("x-adv"), 1), fp(p, Code, &Channel::referer(), 1));
    assert_eq!(channel_type(&Channel::header("X-Forwarded-For")), "header");
    assert_eq!(channel_type(&Channel::user_agent()), "header-oos:user-agent");
    assert_ne!(fp(p, Code, &Channel::user_agent(), 1), fp(p, Code, &Channel::accept_language(), 1));
    assert_ne!(fp(p, Code, &Channel::user_agent(), 1), fp(p, Code, &Channel::header("x-adv"), 1));
    let mp = |part| Channel::Multipart { field: "f".into(), filename: None, value: "v".into(), part };
    assert_ne!(fp(p, Code, &mp(MultipartPart::Name), 1), fp(p, Code, &mp(MultipartPart::Value), 1));
    assert_ne!(fp(p, Code, &Channel::query("id"), 1), fp(p, Code, &Channel::query("id"), 2), "PL");
    assert_ne!(fp(p, Code, &Channel::query("id"), 1), fp(p, Code, &Channel::Json { path: vec!["a".into()] }, 1));
    let s = skeleton(p, Code);
    assert_ne!(fingerprint("B0", "sqli", "query", 1, &s), fingerprint("B1", "sqli", "query", 1, &s), "class");
    assert_ne!(fingerprint("B0", "sqli", "query", 1, &s), fingerprint("B0", "xss", "query", 1, &s), "module");
    assert_ne!(
        fingerprint_at(SKELETON_VERSION, "B0", "sqli", "query", 1, &s),
        fingerprint_at(SKELETON_VERSION + 1, "B0", "sqli", "query", 1, &s),
        "the skeleton version is part of the fingerprint"
    );
    // Length-prefixed fields: moving a byte from one field to the next changes the hash.
    assert_ne!(fingerprint("B0", "sqli", "query", 1, "a b"), fingerprint("B0", "sqliq", "uery", 1, "a b"));
}

/// Fixed values (FNV-1a 64 over explicit bytes, cross-checked with an independent Python
/// implementation of the same encoding): identical on every platform and Rust version. A
/// change here is a fingerprint change and needs a `SKELETON_VERSION` bump.
#[test]
fn fingerprint_fixed_values() {
    assert_eq!(SKELETON_VERSION, 3);
    assert_eq!(fingerprint("B0", "sqli", "query", 1, "N union CMT_LINE select N , N"), "3363deffbc1938c0");
    assert_eq!(fingerprint("B1", "sqli", "cookie", 3, "S_END or S = S"), "4a1c00295c22629a");
    // The version-2 values (FIX-5 D-4).
    assert_eq!(fingerprint_at(2, "B0", "sqli", "query", 1, "N union CMT_LINE select N , N"), "7bb32f3022a24543");
    assert_eq!(fingerprint_at(2, "B1", "sqli", "cookie", 3, "S_END or S = S"), "c0da7fdb415a7155");
    // The version-1 values (PR-5a): the encoding itself is unchanged by the bump.
    assert_eq!(fingerprint_at(1, "B0", "sqli", "query", 1, "N union CMT_LINE select N , N"), "c4d4b1ece4a18b26");
    assert_eq!(fingerprint_at(1, "B1", "sqli", "cookie", 3, "S_END or S = S"), "895a72bbece67fa0");
    assert_eq!(fingerprint_at(0, "", "", "", 0, ""), "0a892dd92ad5f58f");
}
