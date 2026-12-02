// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The XSS hooks of the search engine (PR-6b, [`crate::target::Target`] for [`Html`]):
//! what the shrinking needs to keep a reduction valid and a finding meaningful, the XSS
//! skeleton of a fingerprint, and what a payload needs to run. Every hook is a function of
//! the token stream / subject, never of the chain that produced it, so a finding's
//! features, skeleton, assumptions and trigger are those of its MINIMIZED payload.
//!
//! - [`valid_reduction`] / [`relexes`]: a reduction keeps the tag / attribute structure
//!   (the kept tokens re-lex to exactly themselves), glues no two names together, closes
//!   no fewer tags, stays plausible, and obeys the precise rule (d)
//!   ([`crate::html_lex::ends_open`]);
//! - [`features`] + [`demutate`]: the anti-degeneration invariant (attack features that
//!   must survive; the witness that undoes the evasions the normalizer neutralizes);
//! - [`skeleton_of`] ([`XSS_SKELETON_VERSION`], separate from the SQL one);
//! - [`trigger`]: interaction and trigger-setup state;
//! - [`payload_backends`]: [`Backend::LegacyBrowser`] when the payload itself relies on a
//!   legacy URL attribute.

use crate::html_lex::{
    ends_open, javascript_scheme_end, js_view, lex, lex_auto, plausible, render, script_scheme, JsKind, Kind,
    LexContext, Token,
};
use crate::mutator::xss::{handler_interaction, is_handler_name, LEGACY_URL_ATTRS};
use crate::mutator::{Backend, Html, Interaction, Subject};
use crate::shrink::Feature;
use crate::target::{SetupState, Trigger};

/// Version of the XSS skeleton rules ([`skeleton_of`]) and of the HTML lexer they read.
/// Separate from [`crate::skeleton::SKELETON_VERSION`] (SQLi): it only enters the
/// fingerprints of `xss` findings. Increment on any change to either.
pub const XSS_SKELETON_VERSION: u32 = 1;

// ── the element view ─────────────────────────────────────────────────────────────

/// One attribute of an element: its lower-cased name and its value (quotes stripped,
/// character references NOT decoded), `None` when valueless.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Attr {
    name: String,
    value: Option<String>,
}

/// An element of the payload: a start tag of its own (`tag = Some`), or — `tag = None` —
/// the APPLICATION's element the payload injects attributes into after breaking out of an
/// attribute value (the attributes between the value tail and the first `>`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Element {
    tag: Option<String>,
    attrs: Vec<Attr>,
}

impl Element {
    fn has(&self, name: &str) -> bool {
        self.attrs.iter().any(|a| a.name == name)
    }
    fn tag_is(&self, names: &[&str]) -> bool {
        self.tag.as_deref().is_some_and(|t| names.contains(&t))
    }
}

/// The value text of an attribute-value token, quotes stripped.
fn value_text(t: &Token) -> Option<String> {
    let s = t.text.as_str();
    match t.kind {
        Kind::AttrValueUnq => Some(s.to_string()),
        Kind::AttrValueDq { closed } | Kind::AttrValueSq { closed } => {
            let inner = &s[1..];
            Some(if closed && !inner.is_empty() { inner[..inner.len() - 1].to_string() } else { inner.to_string() })
        }
        _ => None,
    }
}

/// The attributes of the tag whose list starts at `i` (right after `<name`, or after the
/// application's value tail), up to its `>` or the end.
fn attrs_from(tokens: &[Token], mut i: usize) -> Vec<Attr> {
    let mut out = Vec::new();
    while i < tokens.len() && tokens[i].kind != Kind::TagEnd {
        if tokens[i].kind == Kind::AttrName {
            let name = tokens[i].text.to_ascii_lowercase();
            let mut j = i + 1;
            while tokens.get(j).is_some_and(|t| t.kind == Kind::TagWhitespace) {
                j += 1;
            }
            let mut value = None;
            if tokens.get(j).is_some_and(|t| t.kind == Kind::Eq) {
                j += 1;
                while tokens.get(j).is_some_and(|t| t.kind == Kind::TagWhitespace) {
                    j += 1;
                }
                value = tokens.get(j).and_then(value_text);
                if value.is_some() {
                    i = j;
                }
            }
            out.push(Attr { name, value });
        }
        i += 1;
    }
    out
}

/// Every element of the payload, in order (see [`Element`]).
fn elements(tokens: &[Token]) -> Vec<Element> {
    let mut out = Vec::new();
    if tokens.first().is_some_and(|t| t.kind == (Kind::AttrValueTail { closed: true })) {
        out.push(Element { tag: None, attrs: attrs_from(tokens, 1) });
    }
    for (i, t) in tokens.iter().enumerate() {
        if let Some(tag) = t.tag_name() {
            out.push(Element { tag: Some(tag), attrs: attrs_from(tokens, i + 1) });
        }
    }
    out
}

/// The value as the browser reads it inside an attribute: character references decoded
/// (the normalizer's own evasion decoder, which keeps the five structural characters).
fn decoded(value: &str) -> String {
    waf_normalizer::url::html_entity_decode_evasion(value).unwrap_or_else(|| value.to_string())
}

/// JavaScript identifiers that are sinks / sources by themselves (kept by name in the
/// skeleton; their presence in a handler body counts as code, [`js_has_code`]).
const KNOWN_JS: &[&str] = &[
    "alert", "confirm", "prompt", "eval", "print", "fetch", "import", "location", "name", "top", "window", "self",
    "parent", "document", "cookie", "domain", "write", "settimeout", "setinterval", "function", "constructor", "atob",
    "open", "throw", "void", "new", "this",
];

/// The JavaScript of a handler body holds something that runs: a call (`f(` or a tagged
/// template `` f`…` ``), an assignment (`a=` but not `==` / `=>`), or a known sink.
fn js_has_code(js: &str) -> bool {
    let t: Vec<_> = js_view(js).into_iter().filter(|t| t.kind != JsKind::Space).collect();
    t.iter().enumerate().any(|(k, tok)| {
        if tok.kind != JsKind::Ident {
            return false;
        }
        let next = t.get(k + 1);
        let call = next.is_some_and(|n| n.text == "(" || n.kind == JsKind::Template);
        let assign = next.is_some_and(|n| n.text == "=") && !t.get(k + 2).is_some_and(|n| n.text == "=" || n.text == ">");
        call || assign || KNOWN_JS.contains(&tok.text.to_ascii_lowercase().as_str())
    })
}

fn is_script_url(value: &str) -> bool {
    matches!(script_scheme(value), Some("javascript" | "vbscript"))
}

// ── validity of a reduction ──────────────────────────────────────────────────────

/// `render(tokens)` lexes back to exactly `tokens` in `ctx` — for `Unknown`, to exactly
/// what `lex_auto` produces (the stream an XSS mutation leaves in an unknown context,
/// whose context stays `Unknown`: [`crate::mutator::xss`] re-lexes every output).
pub fn relexes(tokens: &[Token], ctx: LexContext) -> bool {
    let text = render(tokens);
    if ctx == LexContext::Unknown {
        lex_auto(&text).1 == tokens
    } else {
        lex(&text, ctx) == tokens
    }
}

/// The maximal runs of adjacent text and character-reference tokens, as
/// `(first index, one past the last, concatenated text)`. A value written with a
/// reference (`javas&#99;ript:…` in a `url` context) lexes as text + entity + text; read as
/// one run it is the URL the browser sees.
fn text_runs(tokens: &[Token]) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if matches!(tokens[i].kind, Kind::Text | Kind::Entity) {
            let start = i;
            let mut text = String::new();
            while i < tokens.len() && matches!(tokens[i].kind, Kind::Text | Kind::Entity) {
                text.push_str(&tokens[i].text);
                i += 1;
            }
            out.push((start, i, text));
        } else {
            i += 1;
        }
    }
    out
}

/// Tokens that would merge with a neighbour if what separated them went away.
fn name_like(t: &Token) -> bool {
    matches!(t.kind, Kind::TagOpen | Kind::AttrName | Kind::AttrValueUnq | Kind::Text | Kind::AttrValueTail { .. })
}

/// `=` tokens not preceded (past whitespace) by an attribute name: the lexer surfaces such
/// an `=` with its value, but HTML5 reads it as the start of an attribute NAME
/// (`unexpected-equals-sign-before-attribute-name`), so a reduction must not create one.
fn lone_eqs(tokens: &[Token]) -> usize {
    (0..tokens.len())
        .filter(|&i| tokens[i].kind == Kind::Eq)
        .filter(|&i| {
            let prev = tokens[..i].iter().rev().find(|t| t.kind != Kind::TagWhitespace);
            prev.is_none_or(|t| t.kind != Kind::AttrName)
        })
        .count()
}

/// Start tags with no `>` after them before the next start tag or the end.
fn unclosed_tags(tokens: &[Token]) -> usize {
    let mut open = false;
    let mut n = 0;
    for t in tokens {
        match t.kind {
            Kind::TagOpen => {
                if open {
                    n += 1;
                }
                open = true;
            }
            Kind::TagEnd => open = false,
            _ => {}
        }
    }
    n + usize::from(open)
}

/// The validity of keeping `kept` (ascending indices) of `orig` in `ctx`:
/// - something other than whitespace is left;
/// - no two name-like tokens that were apart become adjacent (`src` `x` must not become
///   `srcx`, `<img` must not swallow an attribute name);
/// - the kept tokens re-lex to exactly themselves ([`relexes`]): the tag / attribute
///   structure is preserved — an attribute name or a value cannot leave its tag, an `=`
///   cannot lose its value to the next name, a quote cannot open or close differently;
/// - no `=` loses its attribute name ([`lone_eqs`]);
/// - no more tags left without their `>` than before;
/// - a plausible payload stays plausible in its context;
/// - the precise rule (d): the result does not end inside a region the original did not
///   end inside ([`ends_open`]). The PR-3 count of unterminated regions (`_open`) is not
///   used for HTML.
pub fn valid_reduction(orig: &[Token], kept: &[usize], ctx: LexContext, was_plausible: bool, _open: usize) -> bool {
    let tokens: Vec<Token> = kept.iter().map(|&i| orig[i].clone()).collect();
    let blank = |t: &Token| t.kind == Kind::TagWhitespace || (t.kind == Kind::Text && t.text.trim().is_empty());
    if tokens.iter().all(blank) {
        return false;
    }
    if kept.windows(2).any(|w| w[1] != w[0] + 1 && name_like(&orig[w[0]]) && name_like(&orig[w[1]])) {
        return false;
    }
    if !relexes(&tokens, ctx) {
        return false;
    }
    if lone_eqs(&tokens) > lone_eqs(orig) || unclosed_tags(&tokens) > unclosed_tags(orig) {
        return false;
    }
    if was_plausible && !plausible(&tokens, ctx) {
        return false;
    }
    !ends_open(&tokens, ctx) || ends_open(orig, ctx)
}

// ── anti-degeneration: features and witness ──────────────────────────────────────

/// The XSS attack features of a token stream (sorted, deduplicated):
/// - [`Feature::HandlerCode`]: an event-handler attribute whose body (character
///   references decoded) holds a call, an assignment or a known sink ([`js_has_code`]);
/// - [`Feature::ScriptElement`]: a `<script>` start tag followed by non-blank script text;
/// - [`Feature::ScriptUrl`]: a `javascript:` / `vbscript:` URL ([`script_scheme`]) as an
///   attribute value, or as a text value (the whole payload in a `url` context);
/// - [`Feature::AnimationUrl`]: an `<animate>` / `<set>` whose `values` / `to` / `from`
///   is such a URL.
pub fn features(tokens: &[Token]) -> Vec<Feature> {
    let mut out = Vec::new();
    for el in elements(tokens) {
        for a in &el.attrs {
            let Some(v) = &a.value else { continue };
            if is_handler_name(&a.name) && js_has_code(&decoded(v)) {
                out.push(Feature::HandlerCode);
            }
            if is_script_url(v) {
                out.push(Feature::ScriptUrl);
                if el.tag_is(&["animate", "set"]) && matches!(a.name.as_str(), "values" | "to" | "from") {
                    out.push(Feature::AnimationUrl);
                }
            }
        }
    }
    for (i, t) in tokens.iter().enumerate() {
        if t.tag_name().as_deref() == Some("script")
            && tokens[i + 1..].iter().any(|n| n.kind == Kind::ScriptText && !n.text.trim().is_empty())
        {
            out.push(Feature::ScriptElement);
        }
    }
    if text_runs(tokens).iter().any(|(_, _, text)| is_script_url(text)) {
        out.push(Feature::ScriptUrl);
    }
    out.sort();
    out.dedup();
    out
}

/// The de-mutated text of `s` (witness of the anti-degeneration invariant): every evasion
/// the normalizer NEUTRALIZES undone, so the witness is "the same attack, unevaded":
/// - X4: every separator inside a tag (tab, newline, form feed, CR, a `/` between two
///   attributes) becomes one space — the rules read `[\s/]`;
/// - X6: mid-token tags and control bytes are stripped, with the normalizer's own
///   `strip_midtoken_controls` / `strip_midtoken_tags`;
/// - X5: character references are decoded with the normalizer's
///   `html_entity_decode_evasion` (the five structural ones are kept, as it keeps them).
pub fn demutate(s: &Subject<Html>) -> String {
    let t = &s.tokens;
    let mut text = String::new();
    for (i, tok) in t.iter().enumerate() {
        let between_attrs = tok.kind == Kind::Slash && t.get(i + 1).is_some_and(|n| n.kind != Kind::TagEnd);
        if tok.kind == Kind::TagWhitespace || between_attrs {
            text.push(' ');
        } else {
            text.push_str(&tok.text);
        }
    }
    use waf_normalizer::url::{html_entity_decode_evasion, strip_midtoken_controls, strip_midtoken_tags};
    let text = strip_midtoken_controls(&text).unwrap_or(text);
    let text = strip_midtoken_tags(&text).unwrap_or(text);
    html_entity_decode_evasion(&text).unwrap_or(text)
}

/// The assumptions the payload carries by ITSELF, whatever chain made it (computed on the
/// minimized payload, as PR-5b does for multi-statement):
/// - [`Backend::LegacyBrowser`]: a script URL in a legacy URL attribute (`lowsrc`,
///   `dynsrc`, `background`, `code`, `codebase`);
/// - [`Backend::AppStripsMarkup`]: the payload has an event-handler assignment only once
///   mid-token markup / control bytes are stripped (with the normalizer's own
///   `strip_midtoken_tags` / `strip_midtoken_controls`) — the X6 shape, whether X6 made it
///   or the SEED already had it (an X7 move of such a seed changes no step's assumption).
///   A payload whose handler is already there (an X4 form feed, also a C0 byte) is not
///   affected: stripping must CREATE a handler assignment.
pub fn payload_backends(tokens: &[Token]) -> Vec<Backend> {
    let mut out = Vec::new();
    let legacy = elements(tokens).iter().any(|el| {
        el.attrs
            .iter()
            .any(|a| LEGACY_URL_ATTRS.contains(&a.name.as_str()) && a.value.as_deref().is_some_and(is_script_url))
    });
    if legacy {
        out.push(Backend::LegacyBrowser);
    }
    if relies_on_markup_strip(&render(tokens)) {
        out.push(Backend::AppStripsMarkup);
    }
    out
}

/// Stripping mid-token tags, then mid-token controls, yields MORE event-handler
/// assignments (`on…=`) than `text` has.
fn relies_on_markup_strip(text: &str) -> bool {
    use std::sync::OnceLock;
    use waf_normalizer::url::{strip_midtoken_controls, strip_midtoken_tags};
    static HANDLER: OnceLock<regex::Regex> = OnceLock::new();
    let re = HANDLER.get_or_init(|| regex::Regex::new(r"(?i)\bon[a-z]{3,}\s*=").expect("valid pattern"));
    let stripped = strip_midtoken_tags(text).unwrap_or_else(|| text.to_string());
    let stripped = strip_midtoken_controls(&stripped).unwrap_or(stripped);
    re.find_iter(&stripped).count() > re.find_iter(text).count()
}

// ── skeleton ─────────────────────────────────────────────────────────────────────

/// Tag names kept by name in the skeleton (lower case); any other tag is `TAG`.
pub const SKELETON_TAGS: &[&str] = &[
    "a", "animate", "animatemotion", "animatetransform", "applet", "area", "audio", "base", "body", "button",
    "details", "embed", "form", "frame", "frameset", "iframe", "image", "img", "input", "link", "marquee", "math",
    "meta", "object", "script", "select", "set", "source", "style", "svg", "textarea", "video",
];

/// Attribute names kept by name (lower case), besides every `on…` handler; any other name
/// is `ATTR`, or `ATTR_X` when it holds a character outside `[a-z0-9_:.@#-]` (the class
/// the `xss-event-handler` tag-walk accepts — the X1 `fill-name` technique).
pub const SKELETON_ATTRS: &[&str] = &[
    "href", "xlink:href", "src", "action", "formaction", "data", "values", "to", "from", "by", "attributename",
    "autofocus", "tabindex", "contenteditable", "open", "srcdoc", "style", "lowsrc", "dynsrc", "background", "code",
    "codebase", "poster", "type",
];

fn tag_class(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if SKELETON_TAGS.contains(&lower.as_str()) {
        lower
    } else {
        "TAG".to_string()
    }
}

fn attr_class(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if is_handler_name(&lower) || SKELETON_ATTRS.contains(&lower.as_str()) {
        lower
    } else if lower.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:.@#-".contains(&b)) {
        "ATTR".to_string()
    } else {
        "ATTR_X".to_string()
    }
}

/// The classes of a JavaScript fragment ([`js_view`]): known names kept (lower case),
/// other identifiers `I`, numbers `N`, strings `S`, template literals `T`, punctuation
/// verbatim, whitespace dropped.
fn js_classes(js: &str) -> Vec<String> {
    js_view(js)
        .into_iter()
        .filter_map(|t| match t.kind {
            JsKind::Space => None,
            JsKind::Ident => {
                let lower = t.text.to_ascii_lowercase();
                Some(if KNOWN_JS.contains(&lower.as_str()) { lower } else { "I".to_string() })
            }
            JsKind::Number => Some("N".to_string()),
            JsKind::Str => Some("S".to_string()),
            JsKind::Template => Some("T".to_string()),
            JsKind::Punct => Some(t.text.clone()),
            JsKind::Other => Some("OTHER".to_string()),
        })
        .collect()
}

/// The class of a value that may carry code: a script URL → its scheme, flagged `OBF`
/// when it is only a script URL once character references are decoded (X5), then the
/// classes of the code after the scheme; a handler body → its code classes; anything
/// else → `V`, or `VQ` when the value holds a quote (an unquoted value keeping a `"` /
/// `'`, the X1 `quote-in-unquoted` technique).
fn value_class(raw: &str, handler: bool) -> String {
    let body = |js: &str| format!("[{}]", js_classes(js).join(" "));
    match script_scheme(raw) {
        Some("javascript") => match javascript_scheme_end(raw) {
            Some(end) => format!("javascript:{}", body(&raw[end..])),
            None => {
                let d = decoded(raw);
                let end = javascript_scheme_end(&d).unwrap_or(d.len());
                format!("javascript:OBF{}", body(&d[end..]))
            }
        },
        Some(scheme) => format!("{scheme}:V"),
        None if handler => body(&decoded(raw)),
        None if raw.contains(['"', '\'']) => "VQ".to_string(),
        None => "V".to_string(),
    }
}

/// The XSS skeleton of a token stream ([`XSS_SKELETON_VERSION`]): the payload reduced to
/// token classes, so two payloads differing only in literals, identifiers or case share
/// it, while a change of technique (another tag or handler, a separator, a quote, an
/// obfuscated scheme, a filler name outside the rule's class) changes it. Space-joined:
/// - start tag `<name` / end tag `</name>` with the name kept from [`SKELETON_TAGS`]
///   (else `TAG`); `>` as itself; `/` inside a tag `SLASH`;
/// - attribute names: handlers (`on…`) and [`SKELETON_ATTRS`] kept, others `ATTR` /
///   `ATTR_X` ([`attr_class`]); `=` as itself;
/// - attribute values: the quoting is kept (`"…"`, `'…'`, bare) around [`value_class`]
///   (`V` / `VQ`, a script URL with its code classes, or a handler body's code classes);
/// - separators inside a tag: plain spaces leave no class, a form feed is `FF`, other
///   whitespace (tab, newline, CR) `WS`; consecutive identical separators collapse;
/// - text: `TEXT`, or — a run of text and references that is a script URL — one
///   [`value_class`]; an entity `ENT`; a comment
///   `COMMENT`; script content `SCRIPT[…]` with its code classes; the application's value
///   tail `TAIL`; an ambiguous region `AMB`; any other character `OTHER`.
pub fn skeleton_of(tokens: &[Token]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut handler_value = false;
    // A run of text + references that is a script URL is ONE value class.
    let url_runs: Vec<(usize, usize, String)> =
        text_runs(tokens).into_iter().filter(|(_, _, text)| script_scheme(text).is_some()).collect();
    let mut skip_until = 0;
    for (i, t) in tokens.iter().enumerate() {
        if i < skip_until {
            continue;
        }
        if let Some((_, end, text)) = url_runs.iter().find(|(start, _, _)| *start == i) {
            out.push(value_class(text, false));
            skip_until = *end;
            continue;
        }
        let class = match t.kind {
            Kind::TagOpen => format!("<{}", tag_class(&t.text[1..])),
            Kind::TagClose => {
                let name = t.text.trim_start_matches("</").trim_end_matches('>').trim();
                format!("</{}>", tag_class(name))
            }
            Kind::TagEnd => ">".to_string(),
            Kind::Slash => "SLASH".to_string(),
            Kind::TagWhitespace => {
                if t.text.bytes().all(|b| b == b' ') {
                    continue;
                }
                if t.text.contains('\x0c') { "FF" } else { "WS" }.to_string()
            }
            Kind::AttrName => {
                handler_value = is_handler_name(&t.text.to_ascii_lowercase());
                attr_class(&t.text)
            }
            Kind::Eq => "=".to_string(),
            Kind::AttrValueDq { .. } | Kind::AttrValueSq { .. } | Kind::AttrValueUnq => {
                let raw = value_text(t).unwrap_or_default();
                let class = value_class(&raw, handler_value);
                handler_value = false;
                match t.kind {
                    Kind::AttrValueDq { .. } => format!("\"{class}\""),
                    Kind::AttrValueSq { .. } => format!("'{class}'"),
                    _ => class,
                }
            }
            Kind::AttrValueTail { .. } => "TAIL".to_string(),
            Kind::Text => "TEXT".to_string(),
            Kind::Entity => "ENT".to_string(),
            Kind::Comment { .. } => "COMMENT".to_string(),
            Kind::ScriptText => format!("SCRIPT[{}]", js_classes(&t.text).join(" ")),
            Kind::Other => "OTHER".to_string(),
            Kind::Ambiguous => "AMB".to_string(),
        };
        let separator = matches!(class.as_str(), "WS" | "FF");
        if separator && out.last() == Some(&class) {
            continue;
        }
        out.push(class);
    }
    out.join(" ")
}

// ── interaction and trigger setup ────────────────────────────────────────────────

/// Elements that take focus without a `tabindex`.
const FOCUSABLE_TAGS: &[&str] = &["button", "input", "select", "textarea", "iframe", "summary"];

fn focusable(el: &Element) -> bool {
    el.tag_is(FOCUSABLE_TAGS)
        || el.has("tabindex")
        || el.has("contenteditable")
        || (el.tag_is(&["a", "area"]) && el.has("href"))
}

/// Whether `el` carries the setup handler `name` needs to fire (see [`SetupState`]):
/// - `onfocus` / `onfocusin`: `autofocus` on a focusable element ([`focusable`]);
/// - `ontoggle`: a `<details>` with `open`;
/// - `onpageshow` / `onpagehide` / `onhashchange` / `onunload` / `onbeforeunload` /
///   `onpopstate`: dispatched on the window, reached through `<body>` / `<frameset>`;
/// - `onloadstart`: a `<video>` / `<audio>` with a `src`;
/// - `onbegin` / `onend` / `onrepeat`: an SVG animation element;
/// - `onerror`: a resource element with a source to fail on (`src`, `href`, `data`);
/// - `onload`: `<body>` / `<svg>` / `<frameset>`, or a resource element with a source;
/// - any other handler (the gesture ones, or one with no known requirement): its element
///   is enough — the gesture is the interaction, not the setup.
fn setup_complete(name: &str, el: &Element) -> bool {
    let src = el.has("src") || el.has("href") || el.has("data");
    const RESOURCE: &[&str] =
        &["img", "image", "video", "audio", "source", "script", "input", "iframe", "frame", "object", "embed", "link"];
    match name {
        "onfocus" | "onfocusin" => el.has("autofocus") && focusable(el),
        "ontoggle" => el.tag_is(&["details"]) && el.has("open"),
        "onpageshow" | "onpagehide" | "onhashchange" | "onunload" | "onbeforeunload" | "onpopstate" => {
            el.tag_is(&["body", "frameset"])
        }
        "onloadstart" => el.tag_is(&["video", "audio"]) && el.has("src"),
        "onbegin" | "onend" | "onrepeat" => el.tag_is(&["animate", "set", "animatemotion", "animatetransform"]),
        "onerror" => el.tag_is(RESOURCE) && src,
        "onload" => el.tag_is(&["body", "svg", "frameset"]) || (el.tag_is(RESOURCE) && src),
        _ => true,
    }
}

/// What a script URL in attribute `attr` of `el` needs to run: a link or a form submit
/// needs a gesture; a frame / object / legacy attribute loads on its own.
fn url_interaction(attr: &str, el: &Element) -> Interaction {
    match attr {
        "src" if el.tag_is(&["iframe", "frame", "embed"]) => Interaction::None,
        "data" if el.tag_is(&["object"]) => Interaction::None,
        a if LEGACY_URL_ATTRS.contains(&a) => Interaction::None,
        _ => Interaction::UserGesture,
    }
}

/// What the payload needs to run, computed from the payload ITSELF (for a finding: the
/// minimized one, never the chain — a shrinking may drop `autofocus`, and X1 renames a
/// handler without adding its setup). In order:
/// 1. the first event handler: its interaction ([`handler_interaction`]) and its setup —
///    [`SetupState::AppTag`] on the application's element (a breakout with no tag of its
///    own), else complete / missing by [`setup_complete`];
/// 2. a `<script>` element with content: runs on its own, setup complete;
/// 3. a script URL in an attribute: its interaction ([`url_interaction`]), setup complete
///    on an element of the payload, `app-tag` on the application's;
/// 4. a script URL as the value itself (`url` context): `app-tag` — where the application
///    reflects it decides what runs it; the payload says nothing about a gesture, so the
///    interaction is reported `none`;
/// 5. nothing that runs: setup `missing`.
pub fn trigger(s: &Subject<Html>) -> Trigger {
    let els = elements(&s.tokens);
    for el in &els {
        if let Some(a) = el.attrs.iter().find(|a| is_handler_name(&a.name)) {
            let setup = match &el.tag {
                None => SetupState::AppTag,
                Some(_) if setup_complete(&a.name, el) => SetupState::Complete,
                Some(_) => SetupState::Missing,
            };
            return Trigger { interaction: handler_interaction(&a.name), setup };
        }
    }
    if features(&s.tokens).contains(&Feature::ScriptElement) {
        return Trigger { interaction: Interaction::None, setup: SetupState::Complete };
    }
    for el in &els {
        if let Some(a) = el.attrs.iter().find(|a| a.value.as_deref().is_some_and(is_script_url)) {
            let setup = if el.tag.is_some() { SetupState::Complete } else { SetupState::AppTag };
            return Trigger { interaction: url_interaction(&a.name, el), setup };
        }
    }
    if text_runs(&s.tokens).iter().any(|(_, _, text)| is_script_url(text)) {
        return Trigger { interaction: Interaction::None, setup: SetupState::AppTag };
    }
    Trigger { interaction: Interaction::None, setup: SetupState::Missing }
}
