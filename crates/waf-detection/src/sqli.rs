// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

use regex::{RegexSet, RegexSetBuilder};
use tracing::warn;
use waf_core::{Config, Decision, Phase, RequestContext, ScoreItem, Severity, WafModule};

use crate::{all_matches, body_str_values, inspectable_header_values, Rule, LAZY_DFA_CACHE_BYTES};

// ── the SQL numeric literal (M2-F8) ──────────────────────────────────────────────
// ONE definition of a numeric literal for every rule that anchors on a number or takes one
// as an operand, so the families that use it cannot diverge again: 6 (constant predicates),
// 7 (set operators, UNION TABLE / VALUES), 8 (a keyword glued to a number), the E-2 operands
// of the tautologies and the projection literals of UNION / the set operators. Each of them
// had its own number before and missed `.5` / `1E+5` somewhere (FIX-8 §10, §12). The forms
// are the documented ones (FIX-8 §3): integer `1`, decimal `1.5` / `.5` / `1.`, scientific
// notation with an optional sign `1e5` / `1E+5` / `1.5e-3`, hexadecimal `0x1f` (PostgreSQL
// >= 16, MySQL, SQL Server). ASCII digits only: SQL reads no other digit, and NFKC already
// folds the fullwidth ones. The sign is not part of it: an anchor or a projection takes an
// optional sign before it. The forms are pinned per rule by
// `waf-corpus/tests/sqli_numeric_literal.rs`.
macro_rules! sql_number {
    () => {
        r"(?:0x[0-9a-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)"
    };
}

/// A number that IS the start of the value — after optional spaces at its start, after U+FFFE
/// (the multipart fallback's framing marker, a line start) or after U+FFFD (an invalid byte) —
/// with an optional sign: the numeric-context anchor of families 6 and 7 (`1 INTERSECT …`,
/// `-.5 UNION TABLE t`).
///
/// U+FFFD and U+FFFE in the start / boundary / end anchors of this file (FIX-CANON R1): the
/// marker stands for a line break of malformed framing, so a value starts and ends there.
/// U+FFFD stays in these ACCEPTING anchors, which only let a match happen: a decoder that
/// drops invalid bytes (Python `errors="ignore"`, PHP `iconv //IGNORE`) makes the next token
/// start the value, and `tests/multipart_differential.rs` (`invalid-byte` framing) pins the
/// Triggers it carries. Where U+FFFD sits inside SQL for MySQL / PG (a byte >= 0x80 is an
/// identifier character) this only over-matches.
macro_rules! value_start_number {
    () => {
        concat!(r"(?:^|[\x{FFFD}\x{FFFE}])\s*[-+]?", sql_number!())
    };
}

/// Where a token may start without continuing an identifier: the start of the value, U+FFFD or U+FFFE,
/// or an ASCII character that cannot continue an identifier (not a letter, digit, `_`, `$`
/// or `.`). The `regex` crate has no lookbehind, so an anchor that needs "not right after an
/// identifier" consumes this character: `abc1union`, `x_2or`, `v1.2union`, `é1union` and
/// `v2=1` are identifiers or parts of one, not a literal.
macro_rules! token_start {
    () => {
        r"(?:^|[\x00-#%-\-/:-@\[-^`{-\x7f]|[\x{FFFD}\x{FFFE}])"
    };
}

/// A number that ENDS right before a keyword (M2-F8): `1union`, `1=0or`, `1E+5union`.
/// There is no word boundary between a digit and a letter, so the anchor consumes the whole
/// number, after `token_start!`.
macro_rules! number_before_keyword {
    () => {
        concat!(token_start!(), sql_number!())
    };
}

/// Where a token ENDS without continuing an identifier (M2-P1): the end of the value, U+FFFD or U+FFFE,
/// or an ASCII character that cannot continue an identifier — the class of `token_start!`. The
/// `regex` crate has no lookahead, so an operand that must be a whole token consumes this
/// character: in `= same`, `= 3kg`, `> 2kg`, `like 2nd` the `s` / `3` / `2` start a word or a
/// quantity, not an operand; in `=1-- -`, `=x#`, `=1)`, `='a'` and at the end of the value the
/// operand ends there.
macro_rules! token_end {
    () => {
        r"(?:$|[\x00-#%-\-/:-@\[-^`{-\x7f]|[\x{FFFD}\x{FFFE}])"
    };
}

/// The E-2 form of `sqli-tautology-or` / `-and` (0.5.2), for the keyword `$kw`: ONE definition
/// for both rules. The keyword after a word boundary or glued to a number
/// (`number_before_keyword!`, M2-F8), then
///   • `=` between two operands, each a number (`sql_number!`) or a single, optionally quoted,
///     character: `OR 1=1`, `OR 'a'='a'`, `OR x=x`, `OR .5=.5`, `OR 0x1=0x1`;
///   • a comparison (`<` `>` `<>` `!=` `<=` `>=`) or LIKE between two numbers: `OR 1<2`,
///     `OR 1 LIKE 1`.
/// The RIGHT operand of each must END a token (`token_end!`, M2-P1). Before, nothing followed
/// it, so it could be the first character of a word or of a quantity: `\w` took the `s` of
/// `same`, `sql_number!` the `3` of `3kg`. "Total 935 or 85.14 = same price", "2 or 3 =
/// three", "Weight 2 or 3 = 3kg" and "5kg and 6 = six" fired it (4 966 of FIX-8's 100 000
/// generated "units in text" lines). The left operand already ends where `\s*=`, the
/// comparison or `\s+like` begins. Measured (FIX-P1 §7): the end of token after the single
/// character alone removes half of those lines; after the numbers too, all but comparisons of
/// two whole numbers (`Pack of 81 and 65.83 = 602`), which are this form by construction.
/// Whole identifiers as operands (`OR ab=ab`) are NOT taken: "men or women=adult", 20 000
/// more generated lines. Left out (documented): a keyword glued right after the right operand
/// (`… or 1=1and …`, read as `1 AND` by PostgreSQL <= 14) with nothing before OR; after a
/// quote, `)`, a number at the start of the value or a constant predicate, family 6's form
/// takes it (`x' or 1=1and 1=1-- -`). Pinned by the `sqli-p1-e2-*` Triggers and the
/// `sqli-p1-trap-*` traps of the corpus.
macro_rules! e2_form {
    ($kw:literal) => {
        concat!(r"(?:(?-u:\b)|", number_before_keyword!(), ")", $kw, r#"\s+(?:(?:"#, sql_number!(), r#"|['"`]?\w['"`]?)\s*=\s*(?:"#, sql_number!(), r#"|['"`]?\w)"#, token_end!(), "|", sql_number!(), r"\s*(?:<=|>=|<>|!=|<|>)\s*", sql_number!(), token_end!(), "|", sql_number!(), r"\s+like\s+", sql_number!(), token_end!(), ")")
    };
}

// ── the constant predicate (M2-F6, M2-F9) ────────────────────────────────────────
// ONE definition of the literal and of the comparison of a constant predicate, used by
// family 6's constant-predicate form of the tautologies (what may follow OR / AND) and by
// family 9's anchor (what may come BEFORE the operator), so the two cannot diverge. Pinned
// form by form, in every rule that uses them, by `waf-corpus/tests/sqli_predicate_anchor.rs`.

/// A literal of a constant predicate: a number (`sql_number!`), a quoted string of at most
/// `$max` characters, NULL, TRUE or FALSE. No identifier: a predicate with a column in it is
/// not constant, and OR / AND followed by a word is prose. The string bound is the one
/// parameter: 32 after OR / AND (family 6, where the anchor before it is rare), 8 in family
/// 9's anchor, which may start at every quote of the value: with 32 there, the prefilter's
/// lazy DFA ran out of cache on the cache-churning 1 MB input (4.2 s per scan instead of
/// 43 ms; FIX-9 §7). An injected string operand is short (`'1'=0`, `'a'<>null`); a longer one
/// that ends the predicate ends it with a quote, which the breakout anchor takes anyway.
macro_rules! const_literal {
    ($max:literal) => {
        concat!(r#"(?:"#, sql_number!(), r#"|['"][^'"]{0,"#, $max, r#"}['"]|null(?-u:\b)|true(?-u:\b)|false(?-u:\b))"#)
    };
}

/// A comparison of a constant predicate: `=` `<=>` `<>` `!=` `<` `>` `<=` `>=` `[NOT] LIKE`.
macro_rules! const_comparison {
    () => {
        r"(?:<=>|<>|!=|<=|>=|=|<|>|(?:not\s+)?like(?-u:\b))"
    };
}

/// Where the operand that CLOSES a constant predicate ends (M2-P1 D-7): the end of a token
/// (`token_end!`), or a keyword glued right after it. PostgreSQL <= 14 reads `1=1and 1=1` as
/// `1=1 AND 1=1` (`1and` is `1` then `and`, family 8), so `x' or 1=1and 1=1-- -` and `1 or 2
/// between 1 and 3order by 1` are still the form; without the keywords they passed at PL1.
/// The keywords are the ones that may follow a complete predicate: the boolean operators, the
/// set operators and the clauses after WHERE (the projection list of `sqli-set-operator`). A
/// unit or an ordinal after a number (`5pcs`, `3XL`, `2nd`, `15kg`) is none of them.
macro_rules! operand_end {
    () => {
        concat!("(?:", token_end!(), r"|(?:and|or|xor|union|intersect|except|minus|order|limit|group|into|having)(?-u:\b))")
    };
}

/// NOT on a number or a boolean: the first shape of `const_predicate!`, without what ends it
/// (`operand_end!` there, a terminator in family 10).
macro_rules! not_operand {
    () => {
        concat!(r"not(?-u:\b)[\s(]{0,8}(?:", sql_number!(), r"|true(?-u:\b)|false(?-u:\b))")
    };
}

/// A constant predicate that starts with a literal: the other shapes of `const_predicate!`
/// (`IS`, `IN`, a comparison, `BETWEEN`), their closing operand ending at `operand_end!`. The
/// string bound `$max` is the one parameter, as in `const_literal!`: 32 after family 6's
/// anchors, 4 after an identifier (family 10), whose anchor may start at every word.
macro_rules! literal_predicate {
    ($max:literal) => {
        concat!(const_literal!($max), r"[\s)]{0,8}(?:is\s+(?:not\s+)?(?:null|true|false|unknown)(?-u:\b)|(?:not\s+)?in\s*\([\s(]{0,8}", const_literal!($max), operand_end!(), "|", const_comparison!(), r#"[\s(]{0,8}(?:"#, const_literal!($max), operand_end!(), r#"|['"])|(?:not\s+)?between[\s(]{0,8}"#, const_literal!($max), r#"[\s)]{0,8}and[\s(]{0,8}(?:"#, const_literal!($max), operand_end!(), r#"|['"]))"#)
    };
}

/// The constant predicate of family 6 (M2-F6): what may follow OR / AND in the tautologies'
/// constant-predicate form, ONE definition for both rules and every anchor of that form. Each
/// operand is a `const_literal!(32)`, in up to 8 parentheses: `NOT <number|bool>`, `<lit> IS
/// [NOT] NULL|TRUE|FALSE|UNKNOWN`, `<lit> [NOT] IN (<lit>`, `<lit> <cmp> <lit>`, `<lit> [NOT]
/// BETWEEN <lit> AND <lit>`; the right operand of a comparison or of BETWEEN may also be an open
/// string the application closes (`' or 'a'='a`).
/// The operand that ENDS the predicate — the right operand of a comparison, the upper bound of
/// BETWEEN, the first element of IN, the operand of NOT — must END a token (`operand_end!`,
/// M2-P1 D-7), as E-2's right operand since M2-P1. Before, nothing followed it, so it could be
/// the first digit of a word or of a quantity: `4 or 5 = 5pcs`, `12 or 24 > 20kg`, `"Size M"
/// or 3 = 3XL`, `0010708 and 9661424 = 6abbbea` fired it. A string or NULL / TRUE / FALSE
/// already ends with a quote or a word boundary; the open string keeps its own alternative.
/// The anchor of family 9 (`const_predicate_end!`) is not changed: the operator follows its
/// right operand right away (`1=0 or`, `1=0or`), so that operand cannot be the start of a word.
/// Pinned by `waf-corpus/tests/sqli_predicate_anchor.rs` and the `sqli-d7-trap-*` traps.
macro_rules! const_predicate {
    () => {
        concat!("(?:", not_operand!(), operand_end!(), "|", literal_predicate!(32), ")")
    };
}

/// The END of a constant predicate (M2-F9): literal, comparison, literal, each operand in up
/// to 8 parentheses, the left one starting a token (`token_start!`). It anchors an operator
/// placed after the predicate in the middle of the value, the classic blind form `x' and
/// 1=0 INTERSECT select …`, `x' and 1=2 or 'b'>'a'`. A number alone is NOT this anchor
/// (families 6 and 7 take a number only at the start of the value): dates, prices and
/// totals in prose precede `except select …` / `or …` ("valid until 12/31 except select
/// …", "Total 935 or …"); a comparison of two literals does not occur there.
/// QUANTIFIERS: bounded (`{0,8}` parentheses and spaces, `{0,8}` strings: see
/// `const_literal!`). Pinned by `tests/dfa_cache_budget.rs` and the `pred-*` inputs of the
/// `sqli_adversarial` bench.
macro_rules! const_predicate_end {
    () => {
        concat!(token_start!(), r"[\s(]{0,8}", const_literal!(8), r"[\s)]{0,8}", const_comparison!(), r"[\s(]{0,8}", const_literal!(8), r"[\s)]{0,8}")
    };
}

// ── an identifier before OR / AND (M2-F10) ───────────────────────────────────────

/// An identifier that ENDS right before OR / AND (M2 family 10): a whole token (`token_start!`
/// before it) that starts with an ASCII letter, `_` or `$` and goes on with letters, digits,
/// `_`, `$` and `.` (a qualified column, `t.col`). A number is not one: "either 1 or NOT 0",
/// "Total 935 or …" stay out, as in families 6 and 7, which take a number only at the start of
/// the value. Nor is `3kg` (a token that starts with a digit).
macro_rules! identifier_before_keyword {
    () => {
        concat!(token_start!(), r"[a-z_$][0-9a-z_$.]*")
    };
}

/// Family 10 (M2-F10), for the keyword `$kw` and its symbol `$op` (`or` / `\|\|`, `and` /
/// `&&`): the constant predicate after an IDENTIFIER, the anchor families 6 and 9 leave out.
/// An identifier or numeric context (`WHERE id = <value>`) needs a token before OR, and an
/// identifier (`admin`, `col`, `t.col`, `null`) is valid SQL there. After the keyword or the
/// symbol, three shapes:
///   • `literal_predicate!(4)` (IS, IN, a comparison, BETWEEN; operands in parentheses, closing
///     operand at `operand_end!`): `admin or 1 IS NOT NULL`, `x or(0x1)=(0x1)`, `name
///     or'ab'='ab'`, `admin||1=1`, `abc or 1=1and 1=1`;
///   • NOT on a number or a boolean, then what ends an injected predicate (end of the value,
///     U+FFFD / U+FFFE, a comment, `;`, `)`), like family 6's bare boolean: `col or NOT 0`, `id or not
///     0-- -`. Without it, "whether or not 3 people attend" is the form;
///   • a bare TRUE / FALSE, then a comment: `admin or true-- -`, `admin || true-- -`. At the end
///     of the value it is prose ("returns false or true", "Answer true or false") and code
///     (`opts.flag || false;`).
/// The predicate is family 6's (`literal_predicate!`, `not_operand!`): one definition, with
/// strings of at most 4 characters. With 32 (family 6's bound) or 8 (family 9's), the
/// prefilter's lazy-DFA cache was cleared once or twice on the cache-churning 1 MB input and
/// its warm scan went from 2.5 ms to 75-160 ms (FIX-10 §8): the identifier may start at every
/// word, and the string counter overlaps itself. With 4 it is never cleared (5 or more: 1
/// clear). A longer string operand is a documented residual (`admin or 'abcde'='abcde'`); an
/// injected one is short (`'a'='a'`, `'1'<>'2'`).
/// Measured (FIX-10 §7): 0 lines added on every real-world prose and SQL-doc source of
/// families 6-9 and on FIX-9's targeted corpus; 2 lines of 2.79 M of code (`X is the root and 0
/// is unknown`, minified `i&&null!=(null==t`), both AND (PL2); 3 lines of FIX-8's 200 000
/// generated "tokens / codes in text", which glue a keyword to a number on purpose (`b6 or
/// 0547423 = 2749EXCEPT`). A bare TRUE / FALSE without a comment adds 17 real lines (code,
/// SQL docs); NOT without a terminator adds "whether or not 3 people"; an identifier that may be a
/// number adds the "either 1 or NOT 0" trap and 300-400 lines of the targeted corpus each.
/// Left out (documented): an identifier with a non-ASCII letter (`é or 1 IS NULL`), NOT or a
/// bare boolean followed by more SQL (`col or NOT 0 ORDER BY 1`, `col or true and 1=1`), a
/// bare boolean at the end of the value (`admin or true`). Pinned by the `sqli-f10-*` cases.
macro_rules! identifier_predicate_form {
    ($kw:literal, $op:literal) => {
        concat!(identifier_before_keyword!(), r"(?:\s+", $kw, r"(?-u:\b)|\s*", $op, r")[\s(]{0,8}(?:", literal_predicate!(4), "|", not_operand!(), r"\s*(?:$|[\x{FFFD}\x{FFFE}]|--|#|/\*|;|\))|(?:true|false)(?-u:\b)\s*(?:--|#|/\*))")
    };
}

// ── rules ─────────────────────────────────────────────────────────────────────

pub static SQLI_RULES: &[Rule] = &[
    Rule {
        id: "sqli-union-select",
        // UNION [ALL|DISTINCT] SELECT. Two branches (M2-F2):
        //   • whitespace separator — keyword-only, as before (`trade union select committee`
        //     fires by design; the prefilter soundness test relies on it);
        //   • parenthesised separator `UNION(SELECT` / `UNION ((SELECT` (≤4 parens) — prose
        //     like `trade union (select committee)` is common, so this branch also requires a
        //     SQL projection after SELECT: a literal/`*`/`@@`/quote/`(`/`-`, `NULL`, or an
        //     identifier followed by `,` `(` or FROM (optionally after ALL/DISTINCT).
        // Two more branches (M2-F7), UNION before the other query expressions MySQL 8.0.19+,
        // Postgres and SQLite accept in a set operation, each with a requirement that keeps
        // the prose `union values` / `union table` clean:
        //   • `UNION [ALL|DISTINCT] VALUES` (space or ≤4 parens) + `ROW(` (MySQL) or a tuple
        //     whose first element is a literal followed by `,` / `)`, a subquery, a function
        //     call or `@@`: `1 UNION ALL VALUES ROW(1,2)`, `x' UNION VALUES ('a','b')`; `union
        //     values (fairness, solidarity)` has words in its tuple;
        //   • `UNION [ALL|DISTINCT] TABLE <table>` ending the statement (end of value, U+FFFD / U+FFFE,
        //     comment, `;`, `)`), AND an injection anchor before UNION, the one of
        //     `sqli-set-operator` (family 6's): a quote / backtick / `)` anywhere (breakout), a
        //     number only at the start of the value or after U+FFFD / U+FFFE (numeric context), or the end
        //     of a constant predicate (M2-F9, `const_predicate_end!`): `1 UNION TABLE users`,
        //     `x' UNION TABLE users-- -`, `x' and 1=0 UNION TABLE users-- -`. The anchor is needed
        //     because a product
        //     name ends the same way (`Union Table Lamp`, `Collection 2024 Union Table Oak`:
        //     corpus traps `sqli-f7-trap-union-table-product-query`, `…-year-union-table-…`).
        //   Left out: `UNION TABLE t` with a trailing clause (`ORDER BY` / `LIMIT`), and an
        //   empty tuple (`VALUES ()`, not valid SQL).
        // UNION glued to a number (M2-F8): a word boundary OR the end of a numeric literal
        // (`number_before_keyword!`) before UNION, for the SELECT and VALUES branches.
        // PostgreSQL <= 14 reads `1union select 1,2` as `1 UNION SELECT 1,2` (`123abc` is `123`
        // then `abc`, release notes 15 E.21.2; an error from 15 on), and there is no word
        // boundary between `1` and `u`. MySQL reads `1union` as an identifier: matching it there
        // is a superset, never a miss. The TABLE branch has its own value-start anchor, which
        // already allows no space (`1union table t`).
        // NUMBERS (M2-F8): the VALUES literal (`[-+]?` + `sql_number!`) and the parenthesised
        // projection (`sql_number!` beside the first-character class, for `.5`) take every
        // documented form: `1 UNION VALUES (.5,2)`, `1 UNION(SELECT .5)` were B0 before.
        pattern: concat!(r#"(?i)(?:(?-u:\b)|"#, number_before_keyword!(), r#")union(?:\s+(?:all|distinct))?(?:\s+select(?-u:\b)|\s*(?:\(\s*){1,4}select(?-u:\b)\s*(?:(?:all|distinct)\s+)?(?:[\d*@'"`(-]|"#, sql_number!(), r#"|null(?-u:\b)|[\w.$]+\s*(?:,|\(|(?-u:\b)from(?-u:\b)))|(?:\s+|\s*(?:\(\s*){1,4})values\s*(?:row\s*\(|\(\s*(?:(?:[-+]?"#, sql_number!(), r#"|(?:'[^']{0,32}'|"[^"]{0,32}")|null(?-u:\b))\s*[,)]|\(\s*select(?-u:\b)|[0-9a-z_.$]+\(|@@\w)))|(?:['"`)]|"#, const_predicate_end!(), r#"|"#, value_start_number!(), r#")\s*union(?:\s+(?:all|distinct))?(?:\s+|\s*(?:\(\s*){1,4})table\s+(?:[0-9a-z_$]+(?:\.[0-9a-z_$]+)?|`[^`]{1,64}`|"[^"]{1,64}")\s*(?:$|[\x{FFFD}\x{FFFE}]|--|#|/\*|;|\))"#),
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-set-operator",
        // The other SET OPERATORS (M2-F7): `INTERSECT` / `EXCEPT` (and Oracle's `MINUS`) +
        // SELECT. They combine the application's rows with the attacker's SELECT: not an
        // extraction into the page like UNION, but a boolean oracle (`1 EXCEPT SELECT 1 FROM
        // users WHERE substr(password,1,1)='a'` returns the row iff the condition is false),
        // i.e. complete blind extraction, in PostgreSQL, SQLite, MSSQL, MariaDB >= 10.3, MySQL
        // >= 8.0.31 and Oracle. A sibling of `sqli-union-select` rather than a branch: the
        // UNION rule's whitespace branch is keyword-only by design, this one is not (`except
        // select` is an everyday idiom: "all stores except select locations"), and its own id
        // lets an operator see and exclude it on its own. Shape:
        //   anchor · operator [ALL|DISTINCT] · space or ≤4 parens · SELECT [ALL|DISTINCT] ·
        //   projection
        //   • anchor, family 6's (`sqli-tautology-or`): a quote, a backtick or `)` right before
        //     the operator, anywhere in the value (breakout: `x' EXCEPT …`, `1) MINUS (…`), or
        //     a number (`value_start_number!`: sign, then any form of `sql_number!`, `.5` and
        //     `1E+5` included since M2-F8) that IS the start of the value, after optional
        //     spaces or after U+FFFD / U+FFFE (numeric context: `1 INTERSECT …`), or the END of a constant
        //     predicate anywhere in the value (M2-F9, `const_predicate_end!`: literal, comparison,
        //     literal, `x' and 1=0 INTERSECT select …`, `1 and '1'=0 EXCEPT …`, the classic blind
        //     form). A digit alone mid-value is not an anchor: dates and prices precede the
        //     operator in shop prose ("valid until 12/31 except select styles from Adidas", traps
        //     `sqli-f7-trap-{date,price}-except-select-from-brand-*`, `sqli-f9-trap-number-*`);
        //     prose has a word there otherwise;
        //   • projection, SQL-shaped (family 2's, tightened with the shop-prose measurement,
        //     FIX-7 §5): `*`; `@@var`; a literal (number, string ≤32, NULL) followed by what
        //     continues a SQL item (`,` `)` FROM WHERE a set operator ORDER LIMIT GROUP INTO
        //     HAVING, a comment, `;`, the end of the value or U+FFFD / U+FFFE; a keyword may follow a
        //     number with no space, M2-F8: `SELECT 1from users`); `(` + SELECT or a
        //     literal; a function call (`version()`, `concat(…`; with a space only when empty,
        //     `version ()`); or a column list then FROM + a table followed by the end of the
        //     statement or a clause (`username,password FROM users-- -`).
        //   "except select items, see terms", "except select (clearance) models", "except
        //   select 2023 models", "except select items from Nike" are prose: a word in place of
        //   the projection, or FROM followed by more words, or no anchor.
        //   Left out (documented): an operator after an identifier (an injection into an
        //   identifier context); a bare column with no FROM (`EXCEPT SELECT password`, not
        //   valid SQL), a table alias after FROM, a function call with arguments after a
        //   space; a number mid-value with no quote, `)` or comparison before it (`abc 1 EXCEPT
        //   SELECT 1`), and a predicate that is not a comparison of two literals (`x' and NOT 0
        //   INTERSECT …`, `… and 1 IS NULL EXCEPT …`, `… and col=1 EXCEPT …`); a numeric column
        //   glued to FROM after the first item (`SELECT a,1from t`). The projection literal is
        //   `[-+]?` + `sql_number!` since M2-F8 (`1 INTERSECT SELECT .5,2`, `1 EXCEPT SELECT
        //   1E+5,2` were B0). Known residual false positive: `except select <noun> from <brand>`
        //   ending the value right after a quote or `)` (`20% off (outlet) except select styles
        //   from Adidas`), or in a value that is only a number then that phrase (`2024 except
        //   select styles from Adidas`).
        //   QUANTIFIERS: bounded (`{1,4}` parens, `{0,32}` strings, `{0,16}` columns,
        //   `{1,64}` quoted names); the column list is the one nested repetition, over a small
        //   ASCII class. Digits and identifiers are ASCII classes (`[0-9]`, `[0-9a-z_.$]`): the
        //   Unicode `\d` / `\w` doubled the prefilter's lazy-DFA minimum (FIX-7 §7), and an SQL
        //   number or table name in an attack is ASCII (NFKC already folds fullwidth forms).
        pattern: concat!(r#"(?i)(?:['"`)]|"#, const_predicate_end!(), r#"|"#, value_start_number!(), r#")\s*(?:intersect|except|minus)(?:\s+(?:all|distinct))?(?:\s+|\s*(?:\(\s*){1,4})select(?-u:\b)\s*(?:(?:all|distinct)\s+)?(?:\*|@@\w|\(?\s*(?:[-+]?"#, sql_number!(), r#"|(?:'[^']{0,32}'|"[^"]{0,32}")|null(?-u:\b))\s*(?:,|\)|$|[\x{FFFD}\x{FFFE}]|--|#|/\*|;|(?:from|where|union|intersect|except|minus|order|limit|group|into|having)(?-u:\b))|\(\s*select(?-u:\b)|[0-9a-z_.$]+(?:\(|\s+\(\s*\))|[0-9a-z_.$]+(?:\s*,\s*[0-9a-z_.$]+){0,16}\s*(?-u:\b)from\s+(?:[0-9a-z_$]+(?:\.[0-9a-z_$]+)?|`[^`]{1,64}`|"[^"]{1,64}")\s*(?:$|[\x{FFFD}\x{FFFE}]|--|#|/\*|;|\)|,|(?-u:\b)(?:where|union|intersect|except|minus|order|limit|group|having|join|into)(?-u:\b)))"#),
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-tautology-or",
        // OR <operand> <op> <operand> boolean tautology. The regex engine has no
        // backreferences, so we can't enforce equality — we instead constrain the shape:
        //   • `=` form: each operand is a single (optionally quoted) char or a numeric
        //     literal (int/float/scientific/hex): `OR 1=1`, `OR 'a'='a'`, `OR x=x`,
        //     `OR 1.0e1=1e1`, `OR 0x1=0x1`. The single-char operand keeps `'a'='a'`.
        //   • comparison (`<` `>` `<>` `!=` `<=` `>=`) and `LIKE` forms: operands are
        //     restricted to NUMERIC literals (E-2), which catches `OR 1<2` / `OR 1 LIKE 1`
        //     while keeping benign prose with single-char words clean (`a<b or c>d` does
        //     NOT fire, because `c`/`d` are not numeric).
        // Restricting operands to numeric/single-char also rejects benign `or word=word`
        // phrases (e.g. "men or women=adult") that the old space-in-class `+` pattern flagged.
        // Both forms are `e2_form!("or")`; since M2-P1 the right operand must END a token
        // (`token_end!`): `or 85.14 = same`, `or 3 = 3kg`, `or 3 > 2kg` are text, not a
        // tautology (see the macro for the measurement and what is left out).
        //   • breakout form (M2-F1): a closing quote or `)` right before `OR`/`||` (the
        //     injection breakout), then either a QUOTED string (≤32 chars, no inner quote)
        //     compared with `=` `<>` `!=` `LIKE` `IN (` to another quoted operand, or a
        //     `BETWEEN … AND …` over numeric/quoted operands. Quotes on both operands plus
        //     the breakout anchor keep the unquoted `or word=word` prose above clean; the
        //     right operand needs only its opening quote (the app supplies the closing one).
        //   • constant-predicate form (M2-F6): `OR` / `||` followed by a predicate made ONLY
        //     of literals — numbers (int/float/scientific/hex), quoted strings (≤32 chars),
        //     NULL, TRUE/FALSE, inside up to 8 parentheses: `NOT <number|bool>`, a bare
        //     TRUE/FALSE, `<lit> IS [NOT] NULL|TRUE|FALSE|UNKNOWN`, `<lit> [NOT] IN (<lit>`,
        //     `<lit> <cmp> <lit>` (`=` `<=>` `<>` `!=` `<` `>` `<=` `>=` `[NOT] LIKE`; the right
        //     operand may be an open string the app closes), `<lit> [NOT] BETWEEN <lit> AND
        //     <lit>`. A constant predicate after OR is never data; OR followed by a WORD is
        //     prose (`true or false`, `is null or empty`, `or not`), so no identifier is an
        //     operand. Anchors (measured against un-anchored variants, FIX-6 §5): `OR` after a
        //     quote / `)` (as the breakout form) or at the start of the value after an
        //     optional number (numeric context, `1 OR NOT 0`); `||` (OR in MySQL) after a
        //     quote, possibly followed by `)`, or at the start of the value after an optional
        //     number (`1||true`) — never after an identifier or a bare `)` (`f(x) || false`
        //     is code); since M2-F9, `OR` / `||` right after the END of another constant
        //     predicate anywhere in the value (`const_predicate_end!`: literal, comparison,
        //     literal, operands in up to 8 parentheses): `x' and 1=2 or 'b'>'a'-- -`, `1 and 1=0
        //     or NOT 0`, `x' and 1=0 or(1)=(1)-- -`, `x') and 1=2||1=1-- -`, `… or true-- -`. A
        //     comparison of two literals followed by OR / `||` is the classic blind form; a bare
        //     number before OR is still not an anchor ("Total 935 or …"). It also closes the
        //     parenthesised operands the first (E-2) form does not take (`or(1)=(1)`): E-2 stays
        //     keyword-only, and making it take parentheses without an anchor flags spreadsheet
        //     formulas (`=OR(1=1,…)`, FIX-9 §7). "Start of the value" includes right after
        //     U+FFFE (the multipart fallback's framing marker) or U+FFFD (an invalid byte)
        //     (`tests/multipart_differential.rs`, same convention as `xss-javascript-proto`). Two
        //     precision guards from the benign-text measurement: NOT takes a number or a
        //     boolean only (`"x" or not "y"`, `"NULL" or NOT NULL` are prose), and a bare boolean
        //     needs what ends an injected predicate after it (end of value or U+FFFD / U+FFFE, comment,
        //     `;`, `)`; after a quote + `||` a comment only: `=== "1" || true;` is code).
        //     Left out (documented): an OR mid-value with no quote, constant comparison or
        //     identifier before it (`x' and NOT 0 or NOT 0`, `… and 1 IS NULL or …`); MySQL `!0`.
        //     An OR after an IDENTIFIER is family 10's own form (below). The literal and the comparison are `const_literal!` /
        //     `const_comparison!`, shared with the anchor. Known residual false positives: a
        //     value that starts with a number then `or` + a constant predicate (`2 or 3 between 1
        //     and 5`), and text that is itself two constant predicates joined by OR / AND
        //     (`"max" = 10 or "min" > 0`, `5 > 3 and 'five' > 'three'`, `2>1 or not 0`).
        //     QUANTIFIERS: bounded `{0,8}` / `{0,32}` like the breakout form, no nested
        //     repetition; size pinned by `waf-detection/tests/prefilter_size.rs`.
        //     NUMBERS (M2-F8): the value-start anchor's number and every numeric operand of
        //     this form are `sql_number!` (`.5`, `1.`, `1E+5` / `1e-1` were missed: `x' OR
        //     .5=.5-- -`, `1E+5 OR NOT 0`, B0 before), ASCII digits.
        //     The predicate is ONE macro, `const_predicate!`, for every anchor and both rules;
        //     since M2-P1 D-7 the operand that closes it ends a token or is followed by a glued
        //     keyword (`operand_end!`): `4 or 5 = 5pcs`, `"Size M" or 3 = 3XL` are text, `x' or
        //     1=1and 1=1-- -` is still the form (see the macros).
        //   • glued OR (M2-F8): the first (`=` / comparison) form also takes OR right after the
        //     end of a numeric literal (`number_before_keyword!`): `x' and 1=2or 1=1-- -`
        //     (PostgreSQL <= 14 reads `2or` as `2 OR`; no word boundary between `2` and `o`). Its
        //     numeric operands (`=`, comparison, LIKE) are `sql_number!` too: `1 and 1=0 or
        //     .5=.5`, `… or 1e-1<1` were B0 at PL1. The breakout BETWEEN form keeps its own
        //     number: a numeric BETWEEN after a quote is the constant-predicate form's, which
        //     takes every form (`x' or .5 between 0 and 1-- -` is blocked).
        //   • after an identifier (M2-F10, `identifier_predicate_form!`): OR / `||` after a whole
        //     identifier (`admin`, `t.col`; not a number), then family 6's predicate with strings
        //     of at most 4 characters, NOT with what ends an injected predicate after it, or a
        //     bare boolean then a comment: `admin or 1 IS NOT NULL`, `x or(0x1)=(0x1)`, `col or
        //     NOT 0`, `admin||1=1`, `name or'ab'='ab'` were B0 at PL1. The E-2 form is not a
        //     special case of it: E-2 also takes single-character operands (`OR x=x`) and OR
        //     after anything (`, or 1=1`, `935 or 1=1`); keeping both changes no outcome.
        pattern: concat!(r#"(?i)(?:"#, e2_form!("or"), r#"|['"`)]\s*(?:or(?-u:\b)|\|\|)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:"#, const_predicate_end!(), r#"\s*(?:or(?-u:\b)|\|\|)|(?:['"`)]\s*|(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?)or(?-u:\b)|['"][\s)]{0,8}\|\||(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?\|\|)[\s(]{0,8}"#, const_predicate!(), r#"|(?:"#, const_predicate_end!(), r#"\s*(?:or(?-u:\b)|\|\|)|(?:['"`)]\s*|(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?)or(?-u:\b)|(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?\|\|)[\s(]{0,8}(?:true|false)(?-u:\b)\s*(?:$|[\x{FFFD}\x{FFFE}]|--|#|/\*|;|\))|['"][\s)]{0,8}\|\|[\s(]{0,8}(?:true|false)(?-u:\b)\s*(?:--|#|/\*)|"#, identifier_predicate_form!("or", r"\|\|"), ")"),
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-stacked-query",
        // Semicolon followed by a DML/DDL keyword — stacked query injection.
        //
        // The end of the keyword is `(?:$|\W)`, the Unicode word boundary written as a class
        // (FIX-NONASCII, ARCHITECTURE §7): `(?-u:\b)` would also end it at an accented
        // letter and block Spanish prose (`; inserté`, `; callé`), and a Unicode `\b` makes
        // the lazy DFA give up on non-ASCII text.
        // The class CONSUMES one character: valid only while every consumer of the rule
        // uses set membership (`matches` / `is_match`), never a match span.
        pattern: r"(?i);\s*(?:select|insert|update|delete|drop|truncate|exec(?:ute)?|call)(?:$|\W)",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-time-based",
        // The start of the function name is `(?:^|\W)`, the Unicode word boundary written as
        // a class (FIX-NONASCII, ARCHITECTURE §7). `(?-u:\b)` would lose `ſleep(` (`(?i)` folds
        // U+017F to `s`; raw header values get no NFKC copy, and MySQL's case-insensitive
        // name lookup may fold it too), and a Unicode `\b` makes the lazy DFA give up on
        // non-ASCII text.
        // The class CONSUMES one character: valid only while every consumer of the rule
        // uses set membership (`matches` / `is_match`), never a match span.
        pattern: r"(?i)(?:^|\W)(?:sleep|pg_sleep|waitfor\s+delay|benchmark)\s*\(",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-mysql-versioned-comment",
        // MySQL executable comment `/*!...*/` (optionally version-gated `/*!50000`)
        // wrapping a SQL keyword — the classic `/*!UNiOn*/ /*!SeLEct*/` evasion that
        // splits keywords so `union\s+select` can't see them (Fase 10b, gotestwaf
        // sql-injection). Requiring a SQL keyword after `/*!` excludes the benign
        // CSS/JS minifier preservation comment `/*! license … */`.
        pattern: r"(?i)/\*!\d*\s*(?:union|select|insert|update|delete|drop|alter|or|and|where|from|having|exec|cast|concat|sleep)",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-information-schema",
        // Access to the DB metadata catalog — schema/table/column enumeration. The
        // underscore token `information_schema` never appears in benign input ("the
        // information schema of the form" has a space, not `_`). gotestwaf
        // sql-injection `… from information_schema.columns …`.
        pattern: r"(?i)(?-u:\b)information_schema(?-u:\b)",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-json-function",
        // MySQL JSON functions used in boolean/exfil SQLi (`OR JSON_EXTRACT(…)=…`,
        // `AND JSON_DEPTH('{}')!=…`) — gotestwaf sql-injection. A `json_<fn>(` call in
        // a user value is an unequivocal SQL signal (no benign API passes it as data).
        pattern: r"(?i)(?-u:\b)json_(?:extract|depth|keys|search|contains|contains_path|value|arrayagg|objectagg|object|array|quote|unquote|type|valid|length|merge\w*|set|insert|replace|remove|overlaps|table|pretty|storage_\w+)\s*\(",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-tautology-and",
        // Same shape/operands as sqli-tautology-or (E-2): `=` with single-char/numeric
        // operands, plus comparison/LIKE with numeric operands. Rejects benign
        // `and word=word` and keeps `red and blue=mix` clean. Same breakout form as
        // sqli-tautology-or (M2-F1), with `AND`/`&&`, and the same constant-predicate form
        // (M2-F6): `' AND NOT 0`, `1 AND 1 IS NOT NULL`, `'&&'b'>'a` (boolean-blind probes).
        // Same numbers and glued keyword (M2-F8): `sql_number!` in the constant-predicate
        // form and in the first form's operands, AND right after a numeric literal in the
        // first form (`x' or 1=2and 1=1`). Same anchor after a constant predicate (M2-F9): AND /
        // `&&` right after the end of a constant predicate (`x' or 1=0 and NOT 0-- -`,
        // `x' or 1=0&&'b'>'a'-- -`). The same E-2 definition (`e2_form!("and")`), so the same
        // end of token after the right operand (M2-P1): "5kg and 6 = six", "sizes 8 and 10 =
        // 10US" no longer score. The same `const_predicate!`, so the same end of its closing
        // operand (M2-P1 D-7): "0010708 and 9661424 = 6abbbea", "8 and 10 = 10US" no longer score.
        // The same form after an identifier (M2-F10), with AND / `&&`: `abc and 1 is not null`,
        // `abc && 'b'>'a'`.
        pattern: concat!(r#"(?i)(?:"#, e2_form!("and"), r#"|['"`)]\s*(?:and(?-u:\b)|&&)[\s(]{0,8}(?:['"`][^'"`]{0,32}['"`]\s*(?:=|<>|!=|like|in\s*\()\s*['"`]|(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*between\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`][^'"`]{0,32}['"`])\s*and\s*(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e\d+)?|['"`]))|(?:"#, const_predicate_end!(), r#"\s*(?:and(?-u:\b)|&&)|(?:['"`)]\s*|(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?)and(?-u:\b)|['"][\s)]{0,8}&&|(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?&&)[\s(]{0,8}"#, const_predicate!(), r#"|(?:"#, const_predicate_end!(), r#"\s*(?:and(?-u:\b)|&&)|(?:['"`)]\s*|(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?)and(?-u:\b)|(?:^|[\x{FFFD}\x{FFFE}])\s*(?:[-+]?"#, sql_number!(), r#"\s*)?&&)[\s(]{0,8}(?:true|false)(?-u:\b)\s*(?:$|[\x{FFFD}\x{FFFE}]|--|#|/\*|;|\))|['"][\s)]{0,8}&&[\s(]{0,8}(?:true|false)(?-u:\b)\s*(?:--|#|/\*)|"#, identifier_predicate_form!("and", "&&"), ")"),
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "sqli-quote-comment",
        // Single/double quote immediately followed by -- or # comment markers.
        pattern: r#"(?i)['"`]\s*(?:--|#)"#,
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "sqli-cast-convert",
        // CAST(x AS type) or CONVERT(x, type) — common in data exfiltration.
        pattern: r"(?i)(?-u:\b)(?:cast|convert)\s*\(",
        severity: Severity::Notice,
        paranoia: 3,
    },
    Rule {
        id: "sqli-hex-literal",
        // Long hex literals used to encode strings (≥6 hex digits to avoid
        // matching short colour codes like #fff or 0x1A).
        pattern: r"(?i)(?-u:\b)0x[0-9a-f]{6,}(?-u:\b)",
        severity: Severity::Notice,
        paranoia: 3,
    },
    Rule {
        id: "sqli-error-based-fn",
        // Error-based SQLi via the MySQL/MariaDB XPATH functions: the injected
        // `extractvalue(1,concat(0x7e,(SELECT …)))` / `updatexml(…)` forces the DB to
        // echo query results inside an "XPATH syntax error" message (DVWA pentest D-1,
        // confirmed exfiltration of the admin hash). These predicates carry no
        // UNION/OR/comment/tautology token, so the other rules miss them. A
        // `extractvalue(`/`updatexml(` call in request data is an unequivocal SQL signal;
        // prose that merely names the function (no attached `(`) stays clean.
        pattern: r"(?i)(?-u:\b)(?:extractvalue|updatexml)\s*\(",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-error-exp-overflow",
        // Error-based SQLi via arithmetic overflow: `exp(~(SELECT …))` overflows the
        // double and leaks the subquery in the error (D-1). The `~` (bitwise NOT) right
        // after `exp(` is the SQL-specific tell — a benign `exp(2)`/`exp(-1.5)` math call
        // has no `~`, so FP is near-zero.
        pattern: r"(?i)(?-u:\b)exp\s*\(\s*~",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-subquery-exists",
        // Boolean subquery `EXISTS(SELECT …)` used for blind inference (D-1). Requiring
        // `select` after the paren keeps benign prose ("check if the record exists (…)")
        // clean while catching the injected predicate.
        pattern: r"(?i)(?-u:\b)exists\s*\(\s*select(?-u:\b)",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "sqli-mssql-dangerous-proc",
        // MSSQL extended/OLE-automation stored procedures that grant OS-level command
        // execution, registry/file access or outbound HTTP (gotestwaf sql-injection:
        // `EXEC Master.dbo.xp_cmdshell @c`). The proc name is INVOCATION-anchored — preceded
        // by `.`/`;`/`(`/`=` (schema-qualified / stacked / called) or `EXEC[UTE] [schema.]` —
        // so an attack form matches but benign prose that merely NAMES the proc ("how to
        // disable xp_cmdshell") does NOT false-positive. The de-obf channels feed it the
        // decoded Base64Flat form too.
        pattern: r"(?i)(?:[.;(=]\s*|(?-u:\b)exec(?:ute)?\s+(?:[\w$]+\.)*)(?:xp_cmdshell|xp_dirtree|xp_fileexist|xp_reg(?:read|write|deletekey|deletevalue|enumvalues)|sp_oacreate|sp_oamethod|sp_makewebtask|xp_servicecontrol|xp_availablemedia)(?-u:\b)",
        severity: Severity::Critical,
        paranoia: 1,
    },
];

// ── SQL comment evasion (G-1) ───────────────────────────────────────────────────

/// Replace each CLOSED SQL block comment `/* … */` with a single space, so a comment
/// smuggled BETWEEN keywords no longer defeats the `\s+`-based signatures: SQLite (and
/// MySQL/Postgres) treat `/* */` as whitespace, so `UNION/**/SELECT` is valid SQL — but
/// `\bunion\s+select\b` cannot see it. Collapsing to a space (NOT deleting — `UNIONSELECT`
/// would still miss) restores `UNION SELECT`. Mirrors ModSecurity `t:replaceComments`.
///
/// Returns `None` when the value has no `/*` (the common case → no allocation). The
/// collapsed copy is scanned ALONGSIDE the original (never instead of it), so the
/// dedicated `sqli-mysql-versioned-comment` rule still fires on the original `/*!…*/`
/// (which the collapse would otherwise erase). Line comments are collapsed by
/// [`collapse_sql_line_comments`] (M2 famiglia 5); [`collapse_sql_comments`] applies both.
///
/// NOTE (boundary): this runs only in the native `sqli` module. Operator-authored CRS
/// `SecRule`s (the imported-rules engine) do NOT get this transform — a `t:replaceComments`
/// CRS transform is a documented follow-on (see BOUNDARY / ARCHITECTURE §6).
pub(crate) fn collapse_sql_block_comments(s: &str) -> Option<String> {
    if !s.contains("/*") {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    let mut changed = false;
    while let Some(start) = rest.find("/*") {
        match rest[start + 2..].find("*/") {
            Some(end_rel) => {
                out.push_str(&rest[..start]);
                out.push(' '); // the comment becomes a single token separator
                rest = &rest[start + 2 + end_rel + 2..];
                changed = true;
            }
            None => {
                // Unterminated `/*` comments out the remainder → not a token separator
                // (and invalid/inert SQL). Keep it verbatim.
                out.push_str(rest);
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// Replace each SQL LINE comment (`#…` or `--…`) that is FOLLOWED BY A LINE BREAK — the
/// comment text and that one line break — with a single space (M2 famiglia 5).
///
/// G-1 deferred line comments on two grounds. "They terminate the line, so they cannot
/// separate keywords on one line": PR-0 disproved it — a line break right after the
/// comment (literal, or `%0a` the normalizer decodes) puts the next keyword on the next
/// line, and `1 UNION#x%0aSELECT 1,2` is `UNION SELECT` to MySQL (B0 at PL1). "They are far
/// more false-positive-prone in benign text": still true, and handled here.
/// - Only a comment FOLLOWED by a line break is collapsed: that is when it really separates
///   two tokens. A trailing comment with nothing after it (the `-- -` that closes an
///   injection, `C# vs F#`) is left verbatim, so the rules that read it (e.g.
///   `sqli-quote-comment`) see exactly what they saw before.
/// - The copy is scanned ALONGSIDE the original, never instead of it, so the collapse can
///   only add matches; the false positives it can add are text with SQL keywords on both
///   sides of a `#…`/`--…` line (the corpus traps `sqli-f5-trap-*` pin the benign shapes).
/// - Openers: `#` (MySQL) and `--` with ANY next character. MySQL needs `-- ` + a space or
///   a control character, but Postgres, MSSQL, SQLite and Oracle accept `--` alone, so the
///   wider opener covers every dialect (a MySQL-only `--x` form is a superset, never a miss).
/// - Line breaks: LF, CR, CRLF (one break is consumed), and U+FFFE, the framing marker the
///   multipart fallback text puts where a line break was (`waf_normalizer::marker`). NOT
///   U+FFFD (FIX-CANON R1): an invalid byte inside a comment is part of the comment for every
///   database (comments run to a real line break), so `UNION#x` + U+FFFD + `SELECT` is the
///   statement `UNION` and was a false positive.
/// - Left out (documented): comment openers inside SQL string literals are not told apart
///   (no quote tracking: a superset again), and `/* */` is [`collapse_sql_block_comments`]'s.
///
/// Linear: one pass over the bytes for the openers. A line end within 64 bytes of the
/// opener is found inline; otherwise each line-end kind (LF, CR, marker) is found with the
/// standard library's memchr-backed search and its next position cached until the scan
/// passes it, so a kind that never occurs costs one search and a long line
/// is crossed at memchr speed; when no line end follows an opener the scan stops (no later
/// comment can have one either). `None` when nothing was collapsed (no allocation).
pub(crate) fn collapse_sql_line_comments(s: &str) -> Option<String> {
    use waf_normalizer::marker::{FALLBACK_MARKER, FALLBACK_MARKER_UTF8};
    /// The next position of one line-end kind at or after a position; `usize::MAX` = none.
    struct Next {
        find: fn(&str) -> Option<usize>,
        at: Option<usize>,
    }
    impl Next {
        fn from(&mut self, s: &str, i: usize) -> usize {
            match self.at {
                Some(p) if p >= i => p,
                _ => {
                    let p = (self.find)(&s[i..]).map_or(usize::MAX, |r| i + r);
                    self.at = Some(p);
                    p
                }
            }
        }
    }
    let next = |find: fn(&str) -> Option<usize>| Next { find, at: None };
    let (mut lf, mut cr, mut marker) = (next(|h| h.find('\n')), next(|h| h.find('\r')), next(|h| h.find(FALLBACK_MARKER)));
    let b = s.as_bytes();
    let mut out: Option<String> = None;
    let (mut i, mut last) = (0, 0);
    while i < b.len() {
        let c = b[i];
        if c != b'#' && !(c == b'-' && b.get(i + 1) == Some(&b'-')) {
            i += 1;
            continue;
        }
        // `#` and `-` are ASCII, so `i` is a char boundary; so is every line end below.
        // A short line (the dense case) is crossed inline; a longer one, or a missing line
        // end, falls back to the cached memchr searches.
        let near = b[i + 1..].iter().take(64).position(|&c| matches!(c, b'\n' | b'\r' | 0xEF)).map(|r| i + 1 + r);
        let eol = match near {
            Some(j) if b[j] != 0xEF || b[j..].starts_with(FALLBACK_MARKER_UTF8) => j,
            _ => lf.from(s, i).min(cr.from(s, i)).min(marker.from(s, i)),
        };
        if eol == usize::MAX {
            break; // no line break after this comment: it runs to the end, left verbatim
        }
        let end = match b[eol] {
            b'\r' if b.get(eol + 1) == Some(&b'\n') => eol + 2,
            b'\n' | b'\r' => eol + 1,
            _ => eol + FALLBACK_MARKER.len_utf8(),
        };
        let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
        o.push_str(&s[last..i]);
        o.push(' '); // the comment and its line break become one token separator
        last = end;
        i = end;
    }
    out.map(|mut o| {
        o.push_str(&s[last..]);
        o
    })
}

/// Both comment collapses: block comments first ([`collapse_sql_block_comments`]), then
/// line comments followed by a line break ([`collapse_sql_line_comments`]). `None` when
/// neither changed the value (the common case: no allocation). This is the ONE transform
/// the sqli module and the content prefilter apply, so the fast path cannot drift from it.
pub(crate) fn collapse_sql_comments(s: &str) -> Option<String> {
    let block = collapse_sql_block_comments(s);
    let line = collapse_sql_line_comments(block.as_deref().unwrap_or(s));
    line.or(block)
}

// ── module ────────────────────────────────────────────────────────────────────

#[derive(Default)]
pub struct SqliModule {
    rule_set: Option<RegexSet>,
    /// Rules active at the configured paranoia level, index-aligned with `rule_set`.
    active_rules: Vec<&'static Rule>,
}

impl SqliModule {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WafModule for SqliModule {
    fn id(&self) -> &str {
        "sqli"
    }

    fn phase(&self) -> Phase {
        Phase::Body
    }

    fn init(&mut self, cfg: &Config) {
        let pl = cfg.waf.paranoia_level;
        self.active_rules = SQLI_RULES.iter().filter(|r| r.paranoia <= pl).collect();
        // Explicit lazy-DFA budget (M2-F6): the constant-predicate branches of the two
        // tautology rules take this set's minimum cache to ~1.4 MiB, past half of the
        // `regex` default (2 MiB); see `LAZY_DFA_CACHE_BYTES`.
        self.rule_set = Some(
            RegexSetBuilder::new(self.active_rules.iter().map(|r| r.pattern))
                .dfa_size_limit(LAZY_DFA_CACHE_BYTES)
                .build()
                .expect("SQLi rule compilation failed — check patterns at startup"),
        );
    }

    fn inspect(&self, ctx: &RequestContext) -> Decision {
        let Some(rule_set) = &self.rule_set else {
            return Decision::Allow;
        };

        let body_vals = body_str_values(&ctx.normalized.body);

        // G-1 / M2 famiglia 5: build comment-collapsed copies of every scanned value so a
        // `/* */`, or a `#…` / `--…` line comment followed by a line break, smuggled
        // between keywords (`UNION/**/SELECT`, `UNION#x` + LF + `SELECT`) is caught. Scanned
        // ALONGSIDE the originals (see `collapse_sql_comments`), so
        // `sqli-mysql-versioned-comment` still fires on the raw `/*!…*/` and the rules that
        // read a trailing `-- -` see it unchanged. Only values the collapse changes
        // allocate. Declared early so it outlives the borrowing iterators built below.
        let collapsed: Vec<String> = std::iter::once(ctx.normalized.path.as_str())
            .chain(ctx.normalized.query_params.iter().map(|(_, v)| v.as_str()))
            .chain(ctx.normalized.cookies.iter().map(|(_, v)| v.as_str()))
            .chain(body_vals.iter().map(String::as_str))
            .chain(ctx.normalized.derived_decoded.iter().map(String::as_str))
            .chain(inspectable_header_values(ctx))
            .filter_map(collapse_sql_comments)
            .collect();

        let query = ctx.normalized.query_params.iter().map(|(_, v)| v.as_str());
        let cookies = ctx.normalized.cookies.iter().map(|(_, v)| v.as_str());
        let body = body_vals.iter().map(String::as_str);
        let derived = ctx.normalized.derived_decoded.iter().map(String::as_str);

        // URLPath coverage (10c REOPEN, pcap-confirmed): gotestwaf places payloads in the
        // URL PATH; this module must scan the resolved path too (mirrors rce/xss), else a
        // path-placed payload bypasses. The prefilter already scans the path (sound).
        let path = std::iter::once(ctx.normalized.path.as_str());
        // P1-B: also scan the allowlisted request headers (Referer / X-Forwarded-* / custom x-*).
        let headers = inspectable_header_values(ctx);

        let matched = all_matches(
            rule_set,
            path.chain(query)
                .chain(cookies)
                .chain(body)
                .chain(derived)
                .chain(headers)
                .chain(collapsed.iter().map(String::as_str)),
        );
        if matched.is_empty() {
            return Decision::Allow;
        }

        let items: Vec<ScoreItem> = matched
            .iter()
            .map(|&idx| {
                let rule = self.active_rules[idx];
                warn!(
                    request_id = %ctx.request_id,
                    rule_id = %rule.id,
                    severity = ?rule.severity,
                    "sqli detection"
                );
                ScoreItem {
                    rule_id: rule.id.to_string(),
                    severity: rule.severity,
                }
            })
            .collect();

        Decision::Scores(items)
    }
}
