// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

use regex::RegexSet;
use tracing::warn;
use waf_core::{Config, Decision, Phase, RequestContext, ScoreItem, Severity, WafModule};

use crate::{all_matches, body_str_values, inspectable_header_values, Rule};

// ── rules ─────────────────────────────────────────────────────────────────────

pub static XSS_RULES: &[Rule] = &[
    Rule {
        id: "xss-script-tag",
        // <script followed by whitespace, > or /, covering <script>, <script >, <script/>.
        pattern: r"(?i)<script[\s>/]",
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "xss-javascript-proto",
        // The `javascript:` scheme, three branches of ONE rule (a request matching several
        // still scores once — `all_matches` dedups by rule):
        // 1. CALL (Fase 10b): scheme, then any run of non-paren chars, then an identifier
        //    immediately followed by `(`. FP-precise form for free text: the bare
        //    `(?i)javascript\s*:` matched benign prose like "JavaScript: Basics of JavaScript
        //    Language" (Critical/PL1 → 403). The `regex` crate has no lookaround (§8
        //    linear-time), so precision is by structure: an attack `javascript:alert(…)` has
        //    the call, prose has no `(` after the colon.
        // 2. URL ATTRIBUTE (F1 M2 famiglia 4): the scheme as the VALUE of an attribute that
        //    navigates or executes (`href` — also `xlink:href` —, `src`, `action`,
        //    `formaction`, `data`, SVG animation `values`/`from`/`to`, meta-refresh `url`),
        //    WHATEVER follows: there the scheme itself is the danger, call or not (tagged
        //    templates, assignments, `throw`, bracket access). No tag is required (an
        //    attribute-context breakout `" href=…` counts too); precision comes from the
        //    value STARTING with the scheme and from the CLOSED attribute list
        //    (`title="javascript: tips"` stays clean). `srcdoc` is HTML, not a URL.
        // 3. START OF VALUE (famiglia 4): the scheme at the start of an inspected value
        //    (`?url=`, `?next=`, a JSON leaf, Referer — the value reflected into an href).
        //    Followed by a non-space char, or by whitespace + an identifier immediately
        //    followed by a backtick or `[`, or by `\s*=`. A bare scheme + whitespace + prose
        //    ("javascript: the good parts", `{"skills":"javascript: 5 anni"}`) stays clean.
        //    "Start" also means right after U+FFFE, the framing marker the multipart fallback
        //    text writes where a line break was (`waf_normalizer::marker`), so a value a
        //    lenient backend extracts from malformed framing still starts the match
        //    (`tests/multipart_differential.rs`), and right after U+FFFD (an invalid byte), which
        //    a decoder dropping invalid bytes removes (PHP `ENT_IGNORE`, `iconv //IGNORE`).
        //    The marker right after the colon is the end of that value (the next framing
        //    line), not code: a bare `javascript:` value stays clean. U+FFFD is NOT an end
        //    (FIX-CANON R1, §13 regression `xss-canon-r1-*`): the browser reads it as a
        //    character, inside a JS string literal it is ordinary code
        //    (`javascript: (x="<FF>",alert)(1)` was B0 at PL1-3), and a dropping decoder
        //    turns `(al<FF>ert)(1)` into `(alert)(1)`. So the paren groups exclude only the
        //    marker.
        //    PARENTHESISED CALLEE (F1 M2 XSS-APPTAG): whitespace after the colon, then a
        //    closed paren group, then optional whitespace and a call `(` or a template
        //    backtick: `(alert)(1)`, `(0,print)(1)`, `(print)`1``, `(print) (1)`, and the
        //    IIFEs `(()=>…)()` / `(function(){…})()`. The group follows at most ONE inner
        //    paren level (`(?:[^()]|\([^()]*\))*`): deeper nesting is a documented residual
        //    (`xss-apptag-residual-nesting-2`). One group then prose (`javascript: (ES6)
        //    guide`) stays clean; ACCEPTED FP: two groups at the start of a value
        //    (`javascript: (ES6) (2nd ed.)`, `xss-apptag-accepted-fp-two-groups`).
        //    WHITESPACE after the colon and between the groups is the ECMAScript WhiteSpace /
        //    LineTerminator the script source holds: the URL parser percent-encodes non-ASCII
        //    code points of the opaque path and the javascript: URL evaluation percent-decodes
        //    them back (WHATWG URL "basic URL parser", HTML "javascript: URL special case").
        //    `\s` (Unicode White_Space) covers TAB, VT, FF, LF, CR, space, NBSP, the Zs
        //    spaces, U+2028/U+2029, and the normalizer's NFKC already maps NBSP and the Zs
        //    spaces to U+0020. U+FEFF (ZWNBSP) is JS WhiteSpace but not White_Space and NFKC
        //    keeps it: it is added to the class (`xss-apptag-jsurl-feff`). `\s` also holds
        //    U+0085, which JS does not treat as whitespace: matching it is the safe side.
        // Branches 2-3 read the scheme the way the browser URL parser does: TAB/LF/CR are
        // removed anywhere in a URL (`java%09script:`, `java&#x09;script:` — the normalizer
        // keeps them), and leading C0 controls/space are stripped.
        // FREE TEXT without a call is NOT matched: every code indicator has a prose trap
        // (`=`, `;`, backtick, `[`, keywords like `new`/`void`/`throw`), and a mid-text scheme
        // only executes where branches 2-3 already look.
        // ACCEPTED FP: CMS no-op links (`href="javascript:;"`, `"javascript:void 0"`,
        // `"javascript:"`) block at PL1, consistent with `javascript:void(0)`, already
        // blocked by branch 1 in 1.0.3. A no-op carve-out was rejected: it is an evasion
        // surface (`javascript:;<code>`), and the end of an UNQUOTED value is ambiguous
        // (`href=javascript:; onx=…`, `>`, end of input). There is no per-route exclusion
        // of a native rule today (only the global `[modules.xss]` / severity / paranoia /
        // detection-only levers; `SecRuleRemoveById` applies to CRS rules only).
        // QUANTIFIERS (famiglia 3 convention): stars only over single classes, ONE level,
        // inner alternatives disjoint on their first char; the top-level branches 1 and 3
        // share the first consumed char `j` (3 is anchored to `^` / U+FFFD). Size pinned by
        // `waf-detection/tests/prefilter_size.rs`.
        pattern: r#"(?i)javascript\s*:[^()]*[a-z_$][\w$]*\(|(?-u:\b)(?:href|src|action|f(?:ormaction|rom)|data|values|to|url)\s*=[\x00-\x20]*(?:["'`][\x00-\x20]*)?j[\t\n\r]*a[\t\n\r]*v[\t\n\r]*a[\t\n\r]*s[\t\n\r]*c[\t\n\r]*r[\t\n\r]*i[\t\n\r]*p[\t\n\r]*t[\t\n\r]*:|(?:^|[\x{FFFD}\x{FFFE}])[\x00-\x20]*j[\t\n\r]*a[\t\n\r]*v[\t\n\r]*a[\t\n\r]*s[\t\n\r]*c[\t\n\r]*r[\t\n\r]*i[\t\n\r]*p[\t\n\r]*t[\t\n\r]*:(?:[^\s\x{FFFE}]|\s[\s\x{FEFF}]*(?:[a-z_$][\w$.]*(?:[`\[]|\s*=)|\((?:[^()\x{FFFE}]|\([^()\x{FFFE}]*\))*\)[\s\x{FEFF}]*[(`]))"#,
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "xss-event-handler",
        // Inline event handlers, two branches of ONE rule (a request matching both still
        // scores once — `all_matches` dedups by rule):
        // 1. LIST: the real handler names, anywhere (NOT `on\w+`, which matched benign
        //    query params like ?online=true, ?onsale=1 at Critical/PL1). Kept because it
        //    also covers the tag-less attribute-context form (`" onfocus=… autofocus`).
        // 2. TAG (F1 M2 famiglia 3; names and body reworked by famiglia 3b): ANY
        //    `on[a-z]{3,}=` in attribute-NAME position of an open tag, with a LIVE body, so
        //    out-of-list handlers (pageshow, SVG animation begin, focusin, …) are caught
        //    without a list. Precision comes from walking the tag's attribute grammar like
        //    the HTML5 tokenizer: `<` + a letter and the tag name, then `[\s/]+`, then
        //    attributes — name, then nothing / `=` + value. A quoted value is consumed whole
        //    (an `on…=` or `>` inside it never counts) and may be followed by no separator;
        //    an unquoted value runs to whitespace (`/` belongs to it); a valueless name is
        //    followed by `[\s/]+`. So `?online=`, `&onboarding=`, `data-online=`,
        //    `alt="online = …"`, `href=/p/online=1` never reach the handler position.
        //    NAMES (famiglia 3b) follow the tokenizer, not a closed class: a tag name runs to
        //    whitespace, `/` or `>`, an attribute name to whitespace, `/`, `>` or `=`; `?`,
        //    `"`, `(`, `<`, `!`… inside a name are parse errors, not boundaries. The family-3
        //    classes (`[a-z0-9:._-]`, `[a-z0-9_:.@#-]`) let a filler attribute such as `x?y`
        //    (or a tag name such as `x?y`) stop the walk before the handler: the F1
        //    `fill-name` bypass, B0 at PL1-3.
        //    LIVE BODY (famiglia 3b): after `on…=` the body must hold an operator or a call:
        //    a quote, word characters / spaces, then any other character; or word
        //    characters, then a non-word character; or a first character that is neither a
        //    word character nor `=`. A bare number or identifier (`=1`, `=yes`, `=print`,
        //    `="1"`) and a body starting with `=` (`online == true`: a syntax error) run
        //    nothing. The framing marker U+FFFE ends the body like whitespace (the multipart
        //    fallback text puts it where a line break was, as for `xss-javascript-proto`'s
        //    scheme value), so a bare word before it stays inert. U+FFFD does not (FIX-CANON
        //    R1): `onx=a<FF>;print()` and `onx=<FF>print()` run for a decoder that drops the
        //    invalid byte; for one that keeps it, it is a syntax error and the match a false
        //    positive limited to values with an invalid byte. This is the precision the closed name classes
        //    gave for code and prose, now that `?` / `:` are attribute names:
        //    `a <b ? online = 1 : onSuccess = 0`,
        //    `if (a<b && online == true)`, `<x online=yes>` stay clean. Known residual false
        //    positive (documented, no trap possible): code with `<ident` glued to punctuation
        //    and a later live `on…=` (`while (i <n) online = poll();`), the same class as
        //    `a <b and online = poll()`, which the family-3 rule already matched.
        // 3. QUOTE (F1 M2 XSS-APPTAG): the attribute breakout with NO tag of its own. The
        //    payload closes the application's quoted attribute value and adds a handler to
        //    the APPLICATION's element (fuzzer setup `app-tag`): `"` or `'`, then `[\s/]*`
        //    (the HTML tokenizer accepts whitespace, `/`, or nothing after a quoted value),
        //    then a copy of branch 2's attribute walk (filler attributes before the handler:
        //    the F1 `fill-name` variant the reference run reached once the bare form was
        //    closed), then the same `on[a-z]{3,}=` + LIVE BODY as branch 2. The walk is
        //    branch 2's, ONE walk shared by both branches (a separate copy for the quote branch
        //    cleared the lazy-DFA cache on the churn input, FIX-XSS-APPTAG). U+FFFD is an
        //    ordinary name / value character, as the HTML tokenizer reads it. The framing
        //    marker U+FFFE is excluded EVERYWHERE in the walk (tag name, attribute names,
        //    quoted and unquoted values), so a quote of the malformed-multipart framing
        //    (`name="f"`) no longer walks over the line breaks into a benign part value with
        //    a live `on…=` (FIX-CANON R1: the accepted false positive of
        //    `xss-f3b-trap-erb-template` in `lf-only` / `boundary-mismatch` framing is gone).
        //    The input cannot write the marker: the normalizer turns every U+FFFE it did not
        //    write into U+FFFD (`waf_normalizer::marker`, guard
        //    `waf-corpus/tests/fallback_marker_scrub.rs`, Triggers `xss-canon-r1-marker-*`).
        //    The WAF does not know the
        //    value lands in an attribute; the anchor is the shape itself: a quote glued to a
        //    handler assignment with a live body is attribute syntax, prose does not write
        //    it. A quoted body (`="print()"`, `='print()'`) is the body's own quote
        //    alternative. Precision is the body's: `"x" online = yes`, `l'online = il
        //    futuro`, `" online="yes"`, `"x" online == true` stay clean (corpus traps
        //    `xss-apptag-trap-*`). The name stays `on[a-z]{3,}` (the shortest real handler is
        //    `oncut`), as for branch 2. Shares branch 2's walk and tail: the two prefixes start
        //    with `<` / a quote. Known residual false positive (documented, the twin of branch
        //    2's `while (i <n) online = poll();`): code with a string literal and a later live
        //    `on…=` with no `>` between (`s = "a"; online = poll();`,
        //    `xss-apptag-accepted-fp-code-string`). RESIDUALS (documented, ARCHITECTURE.md
        //    §7): a breakout from an UNQUOTED attribute (only whitespace before the handler)
        //    and a value reflected in attribute-NAME position (`<div {p}>`). A whitespace or
        //    start-of-value anchor breaks code traps (`xss-f3b-trap-erb-template`,
        //    `xss-f3b-trap-java-generics`). The fuzzer has no finding for either only because
        //    no seed has those contexts (no `attr-unq` or attribute-name seed), not because
        //    the WAF blocks them.
        //    QUANTIFIERS (deliberate exception to the bounded-`{0,N}` convention): counted
        //    repetitions are unrolled by the `regex` crate and grow both the automaton and
        //    latency, while a bounded value/attribute count is a trivial padding bypass.
        //    So: only stars over single character classes (`[^"]*`, `[^']*`, `[^\s>]*`,
        //    `[^\s/>=]+`, `[\w$\s]*`), ONE level of repetition (the attribute group), and
        //    alternatives disjoint on their first char (`"` / `'` / other; `\s` / `=` / `/`;
        //    body: `"` / `'` / word / other). Linear time either way (precedent: `[^()]*` in
        //    xss-javascript-proto); size is pinned by `waf-detection/tests/prefilter_size.rs`.
        pattern: r#"(?i)(?-u:\b)on(?:error|load|click|auxclick|mouse\w+|pointer\w+|focus|blur|change|submit|key\w+|abort|drag\w+|drop|input|wheel|scroll|toggle|beforetoggle|select|reset|resize|contextmenu|animation\w+|transition\w+|play|pause|ended|canplay|copy|cut|paste)\s*=|(?:<[a-z][^\s/>\x{FFFE}]*[\s/]+|["'][\s/]*)(?:[^\s/>=\x{FFFE}]+(?:\s+(?:=\s*(?:"[^"\x{FFFE}]*"[\s/]*|'[^'\x{FFFE}]*'[\s/]*|[^\s>"'\x{FFFE}][^\s>\x{FFFE}]*\s+)|/[\s/]*)?|=\s*(?:"[^"\x{FFFE}]*"[\s/]*|'[^'\x{FFFE}]*'[\s/]*|[^\s>"'\x{FFFE}][^\s>\x{FFFE}]*\s+)|/[\s/]*))*on[a-z]{3,}\s*=\s*(?:"[\w$\s]*[^\w$\s"\x{FFFE}]|'[\w$\s]*[^\w$\s'\x{FFFE}]|[\w$]+[^\w$\s>"'\x{FFFE}]|[^\w$\s>"'=\x{FFFE}])"#,
        severity: Severity::Critical,
        paranoia: 1,
    },
    Rule {
        id: "xss-dangerous-tag",
        // Tags that are not used for normal content but are common XSS vectors.
        pattern: r"(?i)<(?:iframe|object|embed|applet|link|meta|base)[\s>/]",
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "xss-eval",
        pattern: r"(?i)(?-u:\b)eval\s*\(",
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "xss-js-sink-call",
        // A JS sink invoked directly (`alert(…)`, `prompt(…)`) or via the
        // parenthesized form (`(alert)(1)`) — gotestwaf xss-scripting bypasses without
        // a tag/handler/scheme, and also the literal `alert(1)` left inside entity-
        // obfuscated polyglots. NO `\s*` before `(`: that keeps benign prose with a
        // paren ("confirm (your order)") clean while still catching the attack forms.
        // Warning/PL2 = accumulation-only on this high-traffic module (anti-FP).
        pattern: r"(?i)(?:(?-u:\b)(?:alert|confirm|prompt)(?:\?\.)?\(|\(\s*(?:alert|confirm|prompt)\s*\)\s*\()",
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "xss-js-sink-invocation",
        // A JS sink invoked via Function.prototype method: `alert.call(…)`,
        // `confirm.apply(…)`, `prompt.bind(…)` — gotestwaf xss-scripting bypasses that
        // carry no tag/handler/scheme (`confirm.call(null,1)`, `alert.apply(null,[1])`).
        // `.call(`/`.apply(`/`.bind(` on a sink name is near-zero FP (prose never writes
        // it), but Warning/PL2 keeps it accumulation-only on this high-traffic module.
        pattern: r"(?i)(?-u:\b)(?:alert|confirm|prompt|eval)\s*\.\s*(?:call|apply|bind)\s*\(",
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "xss-document-cookie",
        // Dot OR bracket access: `document.cookie`, `document["cookie"]`,
        // `document['cookie']` (gotestwaf community-xss bracket-notation bypass).
        pattern: r#"(?i)document\s*(?:\.\s*cookie|\[\s*['"]cookie)"#,
        severity: Severity::Warning,
        paranoia: 2,
    },
    Rule {
        id: "xss-vbscript-proto",
        pattern: r"(?i)vbscript\s*:",
        severity: Severity::Notice,
        paranoia: 3,
    },
    Rule {
        id: "xss-data-html-uri",
        // data:text/html URIs used to execute scripts via src or href attributes.
        pattern: r"(?i)data\s*:\s*text/html",
        severity: Severity::Notice,
        paranoia: 3,
    },
    Rule {
        id: "xss-innerhtml",
        pattern: r"(?i)\.innerHTML\s*=",
        severity: Severity::Notice,
        paranoia: 3,
    },
];

// ── module ────────────────────────────────────────────────────────────────────

#[derive(Default)]
pub struct XssModule {
    rule_set: Option<RegexSet>,
    /// Rules active at the configured paranoia level, index-aligned with `rule_set`.
    active_rules: Vec<&'static Rule>,
}

impl XssModule {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WafModule for XssModule {
    fn id(&self) -> &str {
        "xss"
    }

    fn phase(&self) -> Phase {
        Phase::Body
    }

    fn init(&mut self, cfg: &Config) {
        let pl = cfg.waf.paranoia_level;
        self.active_rules = XSS_RULES.iter().filter(|r| r.paranoia <= pl).collect();
        self.rule_set = Some(
            RegexSet::new(self.active_rules.iter().map(|r| r.pattern))
                .expect("XSS rule compilation failed — check patterns at startup"),
        );
    }

    fn inspect(&self, ctx: &RequestContext) -> Decision {
        let Some(rule_set) = &self.rule_set else {
            return Decision::Allow;
        };

        // XSS also inspects the normalized path (in-URL tag injection).
        let path = std::iter::once(ctx.normalized.path.as_str());
        let query = ctx.normalized.query_params.iter().map(|(_, v)| v.as_str());
        let cookies = ctx.normalized.cookies.iter().map(|(_, v)| v.as_str());
        let body_vals = body_str_values(&ctx.normalized.body);
        let body = body_vals.iter().map(String::as_str);
        let derived = ctx.normalized.derived_decoded.iter().map(String::as_str);

        // P1-B: also scan the allowlisted request headers (Referer / X-Forwarded-* / custom x-*).
        let headers = inspectable_header_values(ctx);
        let matched = all_matches(rule_set, path.chain(query).chain(cookies).chain(body).chain(derived).chain(headers));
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
                    "xss detection"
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
