//! Page-driving helpers shared by the CDP engines (Lightpanda and Chromium), so both
//! enforce the same secret-fill guards and per-domain header scoping.

use std::sync::Arc;

use serde_json::{json, Value};
use url::Url;

use crate::cdp::CdpClient;
use crate::config::Config;
use crate::distiller::{DomSnapshot, ElementKind};
use crate::error::{BrowserError, Result};
use crate::nav_guard::{self, NavGuard};
use crate::secrets::canonical_origin;

/// Selector matching interactive elements in the exact document order assigned by
/// `distiller.rs` (which mirrors it, including the ARIA / Angular Material widgets:
/// comboboxes like `<mat-select>`, listboxes, options and popup triggers). Matches in
/// `<svg>` get no ref: always go through [`interactive_els_js`], never index this alone.
pub const INTERACTIVE_SELECTOR: &str = concat!(
    r#"a[href], input:not([type="hidden"]), textarea, select, button, "#,
    r#"[role="combobox"], [role="listbox"], [role="option"], "#,
    r#"[aria-haspopup]:not([aria-haspopup="false"]), mat-select, mat-option"#
);

/// JS statements binding `els` to the elements refs index into: the
/// [`INTERACTIVE_SELECTOR`] matches that aren't an `<svg>` or inside one (the distiller
/// skips SVG subtrees, so counting them here would shift every later ref).
pub fn interactive_els_js() -> String {
    format!(
        r#"const els = [];
                {{
                    const all = document.querySelectorAll({INTERACTIVE_SELECTOR:?});
                    for (let i = 0; i < all.length; i++) if (!all[i].closest("svg")) els.push(all[i]);
                }}"#
    )
}

/// A ref resolved against the snapshot the agent acted on: its index into
/// [`interactive_els_js`] plus what the snapshot said is there. The action JS checks the
/// live element still matches (kind and `name`) and refuses with `STALE_REF` otherwise,
/// so a page change that shifted the refs can't redirect a click to another element.
pub struct RefTarget {
    idx: usize,
    kind: &'static str,
    name: Option<String>,
}

impl RefTarget {
    pub fn resolve(snapshot: Option<&DomSnapshot>, ref_id: &str) -> Result<Self> {
        let idx = parse_ref_index(ref_id)?;
        let el = snapshot
            .and_then(|s| s.elements.iter().find(|e| e.ref_id == ref_id))
            .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))?;
        let kind = match el.kind {
            ElementKind::Link => "link",
            ElementKind::Input => "input",
            ElementKind::Textarea => "textarea",
            ElementKind::Select => "select",
            ElementKind::Button => "button",
            ElementKind::Combobox => "combobox",
            ElementKind::Listbox => "listbox",
            ElementKind::Option => "option",
            ElementKind::Popup => "popup",
        };
        Ok(Self {
            idx,
            kind,
            name: el.name.clone(),
        })
    }

    /// JS binding `el` to the target (`NOT_FOUND` if missing, `STALE_REF` if it no
    /// longer matches the snapshot). The kind test is the distiller's classification
    /// loosened to what holds for every element it gave that kind.
    fn bind_js(&self) -> String {
        let expect = json!({ "kind": self.kind, "name": self.name }).to_string();
        format!(
            r#"{els}
                const el = els[{idx}];
                if (!el) return "NOT_FOUND";
                {{
                    const x = {expect};
                    const tag = String(el.tagName || "").toUpperCase();
                    const a = (n) => el.getAttribute(n);
                    const role = a("role");
                    const ok = ({{
                        link: tag === "A" && a("href") !== null,
                        input: tag === "INPUT",
                        textarea: tag === "TEXTAREA",
                        select: tag === "SELECT",
                        button: tag === "BUTTON" || tag === "INPUT",
                        combobox: role === "combobox" || tag === "MAT-SELECT",
                        listbox: role === "listbox",
                        option: role === "option" || tag === "MAT-OPTION",
                        popup: a("aria-haspopup") !== null && a("aria-haspopup") !== "false",
                    }})[x.kind] === true
                        && (x.name === null || a("name") === x.name || a("formcontrolname") === x.name);
                    if (!ok) return "STALE_REF";
                }}"#,
            els = interactive_els_js(),
            idx = self.idx,
        )
    }
}

pub fn parse_ref_index(ref_id: &str) -> Result<usize> {
    let num_str = ref_id
        .strip_prefix('@')
        .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))?;
    let one_based: usize = num_str
        .parse()
        .map_err(|_| BrowserError::ElementNotFound(ref_id.to_string()))?;
    one_based
        .checked_sub(1)
        .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))
}

pub fn resource_types_to_blocked_patterns(types: &[String]) -> Vec<String> {
    let mut patterns = Vec::new();
    for rt in types {
        match rt.to_ascii_lowercase().as_str() {
            "image" | "images" => patterns.extend([
                "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.svg", "*.ico", "*.avif",
            ]),
            "font" | "fonts" => patterns.extend(["*.woff", "*.woff2", "*.ttf", "*.otf", "*.eot"]),
            "media" => patterns.extend(["*.mp4", "*.webm", "*.mp3", "*.wav", "*.ogg", "*.m3u8"]),
            "stylesheet" | "css" => patterns.extend(["*.css"]),
            _ => {}
        }
    }
    patterns.into_iter().map(str::to_string).collect()
}

/// `<input type>`s that never take typed text, so never a secret.
const NON_TEXT_INPUT_TYPES: [&str; 8] = [
    "hidden", "submit", "button", "image", "reset", "checkbox", "radio", "file",
];

/// What a secret fill was authorised against, taken from the agent's snapshot. The same
/// values are re-verified against the live document when the value is set.
pub struct SecretFillGuard {
    /// Canonical origin of the page the snapshot was taken on.
    pub page_origin: String,
    /// Canonical origin of the element's `<form action>`, if it is inside a form.
    pub form_origin: Option<String>,
    /// Element kind as the distiller reports it: the lowercased `type` for inputs
    /// (default `text`), otherwise the tag name.
    pub element_type: String,
}

impl SecretFillGuard {
    /// Validate `ref_id` in `snap` as a secret target and compute the origins to check.
    pub fn from_snapshot(current_url: &Url, snap: &DomSnapshot, ref_id: &str) -> Result<Self> {
        let el = snap
            .elements
            .iter()
            .find(|e| e.ref_id == ref_id)
            .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))?;
        let element_type = match el.kind {
            ElementKind::Input => el
                .input_type
                .as_deref()
                .unwrap_or("text")
                .trim()
                .to_ascii_lowercase(),
            ElementKind::Textarea => "textarea".to_string(),
            _ => String::new(),
        };
        if element_type.is_empty() || NON_TEXT_INPUT_TYPES.contains(&element_type.as_str()) {
            return Err(BrowserError::InvalidAction {
                ref_id: ref_id.to_string(),
                reason: format!("element kind {:?} cannot receive a secret", el.kind),
            });
        }

        let page_origin = canonical_origin(current_url)?;
        let form_origin = match el.form_index {
            Some(form_idx) => {
                let action_url = match snap.forms.get(form_idx).and_then(|f| f.action.as_deref()) {
                    Some(action) if !action.trim().is_empty() => {
                        current_url.join(action.trim()).map_err(|e| {
                            BrowserError::SecurityViolation(format!(
                                "cannot resolve form action '{action}': {e}"
                            ))
                        })?
                    }
                    _ => current_url.clone(),
                };
                // A `javascript:`/`data:` (opaque-origin) target is never a valid destination.
                Some(canonical_origin(&action_url).map_err(|_| {
                    BrowserError::SecurityViolation(format!(
                        "form action for {ref_id} is not an http(s) origin"
                    ))
                })?)
            }
            None => None,
        };

        Ok(Self {
            page_origin,
            form_origin,
            element_type,
        })
    }
}

/// Name of the `window` property holding the in-page guard API (a string key, so
/// looking it up doesn't depend on page-overridable `Symbol.for`). On Chromium it lives
/// in the guard's isolated world ([`GUARD_WORLD`]), where page script can't see it.
pub const GUARD_KEY: &str = "__browserdGuard";

/// Name of the CDP isolated world the Chromium guard runs in (see [`GuardWorld`]).
pub const GUARD_WORLD: &str = "browserd-guard";

/// Form-data entry the guard adds after emptying a submission it refused but couldn't
/// cancel (`form.submit()` fires no `submit` event, only `formdata`). The browser-level
/// request check ([`crate::nav_guard`]) aborts any navigation carrying it, so the
/// emptied request doesn't navigate the page either. Page script can add it to its own
/// requests too, which only aborts them.
pub const BLOCK_MARKER: &str = "__browserd_blocked";

/// [`BLOCK_MARKER`] variant for a guard whose blocked count browserd can't read (in a
/// popup: the violation JS only walks the page's own frames), so the navigation check
/// counts the block instead. Starts with [`BLOCK_MARKER`].
pub const BLOCK_MARKER_REPORT: &str = "__browserd_blocked_report";

/// Where the in-page guard runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardWorld {
    /// The page's own JS world (Lightpanda): wraps `HTMLFormElement.prototype.submit`
    /// and `attachShadow`, so page script shares the realm with it.
    Main,
    /// A CDP isolated world ([`GUARD_WORLD`], Chromium): same DOM, separate JS globals
    /// and prototypes, invisible to page script, so the page can neither reach the guard
    /// nor patch anything it uses. It can't wrap page-world functions, so it relies on
    /// the `submit` / `formdata` listeners plus the browser-level request check
    /// ([`crate::nav_guard`]).
    Isolated,
}

/// In-page secret submission guard: a check that a form submission the page makes
/// after a secret fill doesn't carry the secret to an origin it wasn't approved for.
/// Built in two variants, [`GUARD_BOOTSTRAP_JS`] ([`GuardWorld::Main`]) and
/// [`ISOLATED_GUARD_JS`] ([`GuardWorld::Isolated`]).
///
/// Installed on every new document (child frames included) via
/// `Page.addScriptToEvaluateOnNewDocument` (see [`install_guard_bootstrap`]) before any
/// page script runs: at session start, before the first navigation, and (Chromium) in
/// every popup the page opens, through auto-attach. Only the main-world variant is also
/// installed lazily by the fill / click / submit JS, for engines without the init
/// script; on Chromium a document without the guard fails closed (`GUARD_UNAVAILABLE`),
/// so nothing planted by the page first can stand in for it. Idempotent. The API is a
/// frozen object in a non-enumerable, non-writable, non-configurable `window[GUARD_KEY]`;
/// state lives in a closure. The natives it uses at submission time (DOM getters and
/// methods, `Reflect.apply`, `URL`, string helpers, `isPrototypeOf`) are captured at
/// install time, and its lists have no prototype, so patching those prototypes later
/// doesn't switch the main-world variant off (the isolated one doesn't share them).
/// It reads `window.document` / `location` live: a window reused by the navigation
/// out of its initial `about:blank` keeps the guard.
///
/// - `record(el, origin, value)`: called by a guarded fill before the value is set.
/// - `filled()` / `holdsSecret(el)` / `textHoldsSecret(text)` / `roots()`: the elements
///   filled with a secret; whether an element was filled with one or holds a filled
///   value (e.g. a re-rendered copy); whether text equals a filled value (or contains one
///   of 8+ characters); and the shadow roots it knows of (main world: every one created
///   with `attachShadow`; isolated world: the closed ones browserd hands it via `addRoot`
///   before a screenshot). Used to mask secrets out of screenshots
///   ([`screenshot_mask_js`]); `stash` / `stashed` keep the active mask between the
///   mask, verify and unmask evaluations (out of page script's reach on Chromium).
/// - A capturing `submit` listener on `window` (the first listener on the path, and not
///   removable, since page JS has no reference to it), a capturing `formdata` listener
///   (fires for every submission, `form.submit()` from any realm included, after every
///   `submit` listener), and in the main world also every shadow root created with
///   `attachShadow` and a wrapped `HTMLFormElement.prototype.submit` that asks the guard
///   of the form's own document. So submissions browserd doesn't start are checked as
///   well: Enter-key implicit submission, `requestSubmit(btn)` / `btn.click()` /
///   `form.submit()` from page JS, and auto-submit on the fill's own input events. A
///   blocked submission is cancelled (`preventDefault` + `stopImmediatePropagation`, so
///   page submit handlers don't see it either) or, at `formdata` (not cancellable),
///   emptied and marked with [`BLOCK_MARKER`]; either way it is counted for
///   [`GUARD_VIOLATION_JS`].
/// - `check(form, submitter)`: the target origin a submission is refused for, or
///   `null`. The target is the submitter's `formaction` if it has the attribute, else
///   the form's `action`; an empty value means the document URL, and otherwise it's
///   resolved against the document's base URL. Refused when, among the fields the form
///   submits (including hidden ones and ones joined via `form="id"`):
///   1. a field browserd filled is approved for a different origin; or (page-level
///      fallback for fields re-rendered as new nodes or copied elsewhere)
///   2. a field holds a value browserd filled (or contains it, for values of 8+
///      characters) approved for a different origin; or
///   3. a non-empty password field goes to an origin that no filled secret was
///      approved for.
///
///   The fills of same-origin ancestor frames and of the opener count too (their
///   guards' `peer` API), so a filled field moved into a form in a same-origin iframe
///   or popup is still recognised there. If the engine doesn't expose
///   `event.submitter`, every `formaction` owned by the form is checked too. Errors
///   fail closed.
///
/// On Chromium this is the first of two layers: every navigation request of every
/// target (popups included) is also checked outside the page, by browser-level request
/// interception ([`crate::nav_guard`]), which the page can't reach. It catches what
/// the in-page listeners can't see: forms in shadow roots (their `submit` / `formdata`
/// events don't leave the root), a form moved into a popup whose `about:blank`
/// document the page reached before the guard could be installed, and a page listener
/// that re-points the form after the guard's check.
///
/// **Not covered** (the protection against hostile script is only filling secrets on
/// origins you trust): script can read the field and send it by `fetch`, XHR,
/// `sendBeacon`, WebSocket, or an image / script / other subresource URL, or encode it
/// before navigating with it. On Lightpanda (main world) script can also defeat this
/// guard, e.g. by grabbing natives from a realm created before it, or by patching
/// natives it doesn't capture; forms inside declarative shadow roots
/// (`<template shadowrootmode>` / `setHTMLUnsafe`) are not covered there, and the
/// wrapped `submit` / `attachShadow` are visible via `Function.prototype.toString`.
///
/// Blocked submissions are counted per document: one followed by a navigation is not
/// reported, and the count is read by whichever action comes next.
///
/// Filled values are kept only in this closure, which lives as long as the document
/// (the same scope as the field holding them).
macro_rules! guard_bootstrap_js {
    ($isolated:literal) => {
        concat!(
            "(function () {\n    const ISOLATED = ",
            $isolated,
            ";",
            r#"
    const W = window, O = Object, apply = Reflect.apply;
    const K = "__browserdGuard", MARKER = "__browserd_blocked", REPORT = "__browserd_blocked_report", hasOwn = O.prototype.hasOwnProperty;
    if (apply(hasOwn, W, [K])) return;
    const getDesc = O.getOwnPropertyDescriptor, defProp = O.defineProperty, isProtoOf = O.prototype.isPrototypeOf, freeze = O.freeze;
    const proto = (C) => C && C.prototype;
    const getter = (C, n) => { const d = proto(C) && getDesc(proto(C), n); return d && d.get; };
    const setProto = O.setPrototypeOf, list = () => setProto([], null);
    const add = (a, x) => { a[a.length] = x; };
    const Str = String, OURL = URL, SP = Str.prototype;
    const strTrim = SP.trim, strLower = SP.toLowerCase, strUpper = SP.toUpperCase, strIndexOf = SP.indexOf;
    const E = Element.prototype, FP = proto(W.HTMLFormElement), NLP = proto(W.NodeList);
    const getAttr = E.getAttribute, hasAttr = E.hasAttribute, closest = E.closest;
    const qsa = Document.prototype.querySelectorAll, byId = Document.prototype.getElementById;
    const addEL = EventTarget.prototype.addEventListener;
    const prevent = Event.prototype.preventDefault, stopNow = Event.prototype.stopImmediatePropagation;
    const targetGet = getter(Event, "target"), SEP = proto(W.SubmitEvent), submitterGet = getter(W.SubmitEvent, "submitter");
    const tagGet = getter(Element, "tagName"), inVal = getter(W.HTMLInputElement, "value"), taVal = getter(W.HTMLTextAreaElement, "value");
    const elsGet = getter(W.HTMLFormElement, "elements"), baseGet = getter(Node, "baseURI"), originGet = getter(URL, "origin");
    const docGet = getter(Node, "ownerDocument"), viewGet = getter(Document, "defaultView"), urlGet = getter(Document, "URL");
    const nlLen = getter(W.NodeList, "length"), nlItem = NLP && NLP.item;
    const hcLen = getter(W.HTMLCollection, "length"), hcItem = proto(W.HTMLCollection) && proto(W.HTMLCollection).item;
    const fdGet = getter(W.FormDataEvent, "formData"), FDP = proto(W.FormData);
    const fdKeys = FDP && FDP.keys, fdDelete = FDP && FDP.delete, fdAppend = FDP && FDP.append;
    let iterNext = null;
    try { iterNext = O.getPrototypeOf(apply(fdKeys, new W.FormData(), [])).next; } catch (e) {}
    const nativeSubmit = FP && FP.submit, nativeAttachShadow = E.attachShadow;
    const formGets = list();
    const formOwners = [W.HTMLInputElement, W.HTMLTextAreaElement, W.HTMLButtonElement, W.HTMLSelectElement, W.HTMLObjectElement, W.HTMLOutputElement, W.HTMLFieldSetElement];
    for (let i = 0; i < formOwners.length; i++) {
        const g = getter(formOwners[i], "form");
        if (g) add(formGets, { __proto__: null, p: proto(formOwners[i]), g: g });
    }
    const wm = new WeakMap(), wmGet = WeakMap.prototype.get, wmSet = WeakMap.prototype.set;
    const recs = list(), filledEls = list(), shadowRoots = list();
    let blocked = 0, stashed = null, lastSubmit = null;
    const attr = (x, n) => apply(getAttr, x, [n]);
    const lower = (s) => apply(strLower, apply(strTrim, Str(s), []), []);
    const tagOf = (x) => { try { return apply(strUpper, Str(apply(tagGet, x, [])), []); } catch (e) { return ""; } };
    const valueOf = (x) => { const t = tagOf(x); const g = t === "INPUT" ? inVal : t === "TEXTAREA" ? taVal : null; return g ? apply(g, x, []) : null; };
    const isNodeList = (a) => !!NLP && apply(isProtoOf, NLP, [a]);
    const len = (a) => { const g = isNodeList(a) ? nlLen : hcLen; return g ? apply(g, a, []) : a.length; };
    const at = (a, i) => { const f = isNodeList(a) ? nlItem : hcItem; return f ? apply(f, a, [i]) : a[i]; };
    // The document a node belongs to (this window's for a detached or unknown node).
    const docOf = (x) => { try { return (docGet && apply(docGet, x, [])) || W.document; } catch (e) { return W.document; } };
    const owner = (x) => {
        for (let i = 0; i < formGets.length; i++) {
            if (apply(isProtoOf, formGets[i].p, [x])) { const f = apply(formGets[i].g, x, []); if (f) return f; break; }
        }
        const id = attr(x, "form");
        return (id ? apply(byId, docOf(x), [id]) : null) || apply(closest, x, ["form"]);
    };
    const target = (f, s) => {
        let raw = null;
        if (s && apply(hasAttr, s, ["formaction"])) raw = attr(s, "formaction");
        else if (f && apply(hasAttr, f, ["action"])) raw = attr(f, "action");
        raw = raw === null ? "" : apply(strTrim, Str(raw), []);
        try {
            const d = docOf(f);
            const here = d === W.document || !urlGet ? W.location.href : apply(urlGet, d, []);
            return apply(originGet, new OURL(raw === "" ? here : raw, (baseGet && apply(baseGet, d, [])) || here), []);
        } catch (e) { return "null"; }
    };
    const fields = (f) => {
        const out = list();
        try {
            const own = elsGet ? apply(elsGet, f, []) : null;
            if (own) { const n = len(own); for (let i = 0; i < n; i++) add(out, at(own, i)); }
        } catch (e) {} // the document scan below still covers light-DOM fields
        const xs = apply(qsa, docOf(f), ["input, textarea"]), n = len(xs);
        for (let i = 0; i < n; i++) { const x = at(xs, i); if (owner(x) === f) add(out, x); }
        return out;
    };
    const matches = (v, r) => v === r.v || (r.v.length >= 8 && apply(strIndexOf, v, [r.v]) !== -1);
    // This document's fills, for its own checks and the guards of same-origin frames and
    // popups it is an ancestor / opener of.
    const peer = freeze({
        __proto__: null,
        count: () => recs.length,
        originOf: (x) => apply(wmGet, wm, [x]),
        origins: (out) => { for (let j = 0; j < recs.length; j++) add(out, recs[j].o); },
        valueOrigins: (v, out) => { for (let j = 0; j < recs.length; j++) if (matches(v, recs[j])) add(out, recs[j].o); },
    });
    // This guard plus those of same-origin ancestors and the opener: a filled field moved
    // into another document is still recognised there.
    const everyone = () => {
        const out = list();
        add(out, peer);
        const visit = (w) => {
            try { if (w && w !== W && apply(hasOwn, w, [K])) { const p = w[K].peer; if (p) add(out, p); } } catch (e) {}
        };
        try { let c = W, p = W.parent; for (let i = 0; i < 16 && p && p !== c; i++) { visit(p); c = p; p = p.parent; } } catch (e) {}
        try { visit(W.opener); } catch (e) {}
        return out;
    };
    const total = (ps) => { let n = 0; for (let i = 0; i < ps.length; i++) n += ps[i].count(); return n; };
    const originIn = (ps, x) => { for (let i = 0; i < ps.length; i++) { const o = ps[i].originOf(x); if (o !== undefined) return o; } return undefined; };
    const valueIn = (ps, v) => { const out = list(); for (let i = 0; i < ps.length; i++) ps[i].valueOrigins(v, out); return out; };
    const refused = (xs, to, ps) => {
        const all = list();
        for (let i = 0; i < ps.length; i++) ps[i].origins(all);
        let approved = false;
        for (let j = 0; j < all.length; j++) if (all[j] === to) approved = true;
        for (let i = 0; i < xs.length; i++) {
            const x = xs[i];
            const o = originIn(ps, x);
            if (o !== undefined && o !== to) return true;
            const v = valueOf(x);
            if (typeof v !== "string" || v === "") continue;
            if (!approved && tagOf(x) === "INPUT" && lower(attr(x, "type") || "") === "password") return true;
            const vo = valueIn(ps, v);
            for (let j = 0; j < vo.length; j++) if (vo[j] !== to) return true;
        }
        return false;
    };
    const check = (f, s, anySubmitter) => {
        if (!f) return null;
        const ps = everyone();
        if (total(ps) === 0) return null;
        const xs = fields(f);
        const tos = list();
        add(tos, target(f, s));
        if (anySubmitter) {
            const fa = apply(qsa, docOf(f), ["[formaction]"]), n = len(fa);
            for (let i = 0; i < n; i++) { const b = at(fa, i); if (owner(b) === f) add(tos, target(f, b)); }
        }
        for (let i = 0; i < tos.length; i++) if (refused(xs, tos[i], ps)) return tos[i];
        return null;
    };
    const anyFills = () => { if (recs.length > 0) return true; try { return total(everyone()) > 0; } catch (e) { return true; } };
    const allowed = (f, s, anySubmitter) => {
        let bad;
        try { bad = check(f, s, anySubmitter) !== null; } catch (e) { bad = anyFills(); }
        if (bad) blocked++;
        return !bad;
    };
    const onSubmit = (e) => {
        let f;
        try { f = apply(targetGet, e, []); if (!FP || !apply(isProtoOf, FP, [f])) return; } catch (err) { return; }
        const known = !!submitterGet && !!SEP && apply(isProtoOf, SEP, [e]);
        let s = null;
        try { if (known) s = apply(submitterGet, e, []); } catch (err) {}
        if (!allowed(f, s, !known)) { lastSubmit = null; apply(prevent, e, []); apply(stopNow, e, []); return; }
        // Its `formdata` event comes next, in the same task: re-checked there with this submitter.
        lastSubmit = { __proto__: null, f: f, s: s };
    };
    // Every submission builds its entry list after all `submit` listeners ran (and
    // `form.submit()` fires no `submit` event at all), so the target is checked again
    // here. Not cancellable: a refused one is emptied and marked instead.
    const onFormData = (e) => {
        let f;
        try { f = apply(targetGet, e, []); if (!FP || !apply(isProtoOf, FP, [f])) return; } catch (err) { return; }
        const s = lastSubmit && lastSubmit.f === f ? lastSubmit.s : null;
        lastSubmit = null;
        if (allowed(f, s, false)) return;
        let fd = null;
        try { fd = apply(fdGet, e, []); } catch (err) { return; }
        try {
            const names = list(), it = apply(fdKeys, fd, []);
            for (let r = apply(iterNext, it, []); !r.done; r = apply(iterNext, it, [])) add(names, r.value);
            for (let i = 0; i < names.length; i++) apply(fdDelete, fd, [names[i]]);
        } catch (err) {}
        // In a popup (its top window has an opener) browserd never reads this guard's
        // count, so the navigation check is asked to count the block instead.
        let popup = true;
        try { popup = !!W.top.opener; } catch (err) {}
        if (popup) blocked--;
        try { apply(fdAppend, fd, [popup ? REPORT : MARKER, "1"]); } catch (err) {}
    };
    apply(addEL, W, ["submit", onSubmit, true]);
    if (fdGet) apply(addEL, W, ["formdata", onFormData, true]);
    if (!ISOLATED) {
        // The guard of the document a node belongs to, when that's another frame's.
        const guardOf = (node) => {
            try {
                const v = apply(viewGet, apply(docGet, node, []), []);
                if (v && v !== W && apply(hasOwn, v, [K])) return v[K];
            } catch (e) {}
            return null;
        };
        // Method shorthand: no inner name binding to the wrapper itself.
        const wrappers = {
            submit() {
                const g = guardOf(this);
                if (!(g ? g.submitAllowed(this) : allowed(this, null, false))) return;
                return apply(nativeSubmit, this, arguments);
            },
            attachShadow() {
                const root = apply(nativeAttachShadow, this, arguments);
                apply(addEL, root, ["submit", onSubmit, true]);
                if (fdGet) apply(addEL, root, ["formdata", onFormData, true]);
                add(shadowRoots, root);
                return root;
            },
        };
        const wrap = (obj, name) => defProp(obj, name, { value: wrappers[name], writable: true, enumerable: true, configurable: true });
        if (nativeSubmit) wrap(FP, "submit");
        if (nativeAttachShadow) wrap(E, "attachShadow");
    }
    const NON_TEXT = ["hidden", "submit", "button", "image", "reset", "checkbox", "radio", "file"];
    const fillCheck = (el, page, type, form) => {
        if (W.location.origin !== page) return "ORIGIN_MISMATCH";
        const tag = tagOf(el);
        const t = tag === "INPUT" ? (lower(attr(el, "type") || "") || "text") : apply(strLower, tag, []);
        if (t !== type) return "TYPE_MISMATCH";
        if (tag !== "INPUT" && tag !== "TEXTAREA") return "NOT_FILLABLE";
        if (tag === "INPUT") for (let i = 0; i < NON_TEXT.length; i++) if (NON_TEXT[i] === t) return "NOT_FILLABLE";
        const f = owner(el);
        if (f) {
            if (target(f, null) !== form) return "ORIGIN_MISMATCH";
            const fa = apply(qsa, docOf(f), ["[formaction]"]), n = len(fa);
            for (let i = 0; i < n; i++) { const b = at(fa, i); if (owner(b) === f && target(f, b) !== form) return "FORMACTION_MISMATCH"; }
        }
        return null;
    };
    const holds = (v) => typeof v === "string" && v !== "" && valueIn(everyone(), v).length > 0;
    defProp(W, K, { enumerable: false, writable: false, configurable: false, value: freeze({
        __proto__: null,
        owner: owner,
        target: target,
        fillCheck: fillCheck,
        peer: peer,
        record: (el, o, v) => { apply(wmSet, wm, [el, o]); add(filledEls, el); add(recs, { __proto__: null, o: Str(o), v: Str(v) }); },
        filled: () => { const out = list(); for (let i = 0; i < filledEls.length; i++) add(out, filledEls[i]); return out; },
        roots: () => { const out = list(); for (let i = 0; i < shadowRoots.length; i++) add(out, shadowRoots[i]); return out; },
        // Isolated world only (unreachable by page script there): closed shadow roots
        // browserd found over CDP, for masking.
        addRoot: ISOLATED ? (r) => { add(shadowRoots, r); } : undefined,
        textHoldsSecret: (t) => typeof t === "string" && (holds(t) || holds(apply(strTrim, t, []))),
        stash: (v) => { stashed = v; },
        stashed: () => stashed,
        holdsSecret: (x) => originIn(everyone(), x) !== undefined || holds(valueOf(x)),
        check: (f, s) => check(f, s, false),
        submitAllowed: (f) => allowed(f, null, false),
        take: () => { const n = blocked; blocked = 0; return n; },
    }) });
})();"#
        )
    };
}

/// [`guard_bootstrap_js!`] for the page's own world ([`GuardWorld::Main`], Lightpanda).
pub const GUARD_BOOTSTRAP_JS: &str = guard_bootstrap_js!("false");

/// [`guard_bootstrap_js!`] for the [`GUARD_WORLD`] isolated world
/// ([`GuardWorld::Isolated`], Chromium).
pub const ISOLATED_GUARD_JS: &str = guard_bootstrap_js!("true");

/// Statements run at the start of every guarded fill / click / submit evaluation, binding
/// the guard to `G`. In the main world the guard is installed first if the init script
/// didn't (engine without `addScriptToEvaluateOnNewDocument`, or a document that
/// predates it). In the isolated world it never is: there the init script runs when the
/// document's JS is first set up, before any page script, and a missing guard means
/// something went wrong, so the action fails closed (`GUARD_UNAVAILABLE`).
fn guard_prelude(world: GuardWorld) -> String {
    match world {
        GuardWorld::Main => format!(
            "\n                {GUARD_BOOTSTRAP_JS}\n                const G = window[{GUARD_KEY:?}];"
        ),
        GuardWorld::Isolated => format!("\n                const G = window[{GUARD_KEY:?}];"),
    }
}

/// Register the guard ([`GUARD_BOOTSTRAP_JS`], or [`ISOLATED_GUARD_JS`] in the
/// [`GUARD_WORLD`] world) to run first in every new document of the page. Best-effort:
/// without it, main-world engines get the guard lazily at fill time, and isolated-world
/// actions fail closed.
pub async fn install_guard_bootstrap(
    client: &CdpClient,
    session_id: Option<&str>,
    world: GuardWorld,
) {
    let params = match world {
        GuardWorld::Main => json!({ "source": GUARD_BOOTSTRAP_JS }),
        GuardWorld::Isolated => json!({ "source": ISOLATED_GUARD_JS, "worldName": GUARD_WORLD }),
    };
    if let Err(e) = client
        .call_with_session("Page.addScriptToEvaluateOnNewDocument", params, session_id)
        .await
    {
        tracing::warn!(error = %e, "guard bootstrap not registered");
    }
}

/// JS that sets element `idx`'s value in a single `Runtime.evaluate`. With a `guard`
/// (secret fills), the live document's origin, the element's type and its form's action
/// origin are re-verified in that same evaluation (by the guard's `fillCheck`, using its
/// captured natives), so a redirect or re-render after the snapshot cannot steer the
/// secret elsewhere. That includes the `formaction` of every element owned by the form
/// (also ones outside it joined via `form="id"`). The filled element, its value and
/// approved target origin are then recorded with the in-page submission guard
/// ([`GUARD_BOOTSTRAP_JS`]) before the value is set. Interpret the result with
/// [`check_inject_result`].
pub fn inject_value_js(
    target: &RefTarget,
    value: &str,
    guard: Option<&SecretFillGuard>,
    world: GuardWorld,
) -> Result<String> {
    let val_json = serde_json::to_string(value)
        .map_err(|e| BrowserError::Internal(format!("serialize value failed: {e}")))?;
    let guard_json = match guard {
        Some(g) => json!({
            "page": g.page_origin,
            "form": g.form_origin.as_deref().unwrap_or(&g.page_origin),
            "type": g.element_type,
        })
        .to_string(),
        None => "null".to_string(),
    };

    Ok(format!(
        r#"(function() {{
                {bind}
                const g = {guard_json};
                if (g) {{{prelude}
                    if (!G) return "GUARD_UNAVAILABLE";
                    const bad = G.fillCheck(el, g.page, g.type, g.form);
                    if (bad) return bad;
                    // Record the approved target before the value is set (fails closed).
                    G.record(el, g.form, {val_json});
                }}
                const proto = el.tagName === "TEXTAREA"
                    ? window.HTMLTextAreaElement && window.HTMLTextAreaElement.prototype
                    : el.tagName === "SELECT"
                    ? window.HTMLSelectElement && window.HTMLSelectElement.prototype
                    : window.HTMLInputElement && window.HTMLInputElement.prototype;
                const desc = proto && Object.getOwnPropertyDescriptor(proto, "value");
                if (desc && desc.set) {{
                    desc.set.call(el, {val_json});
                }} else {{
                    el.value = {val_json};
                }}
                el.dispatchEvent(new Event("input", {{ bubbles: true }}));
                el.dispatchEvent(new Event("change", {{ bubbles: true }}));
                return "OK";
            }})()"#,
        bind = target.bind_js(),
        prelude = guard_prelude(world),
    ))
}

/// JS that clicks element `idx`. A submission the guard blocked before this action
/// (e.g. a page timer) is reported as `BLOCKED_BEFORE` without clicking, so it isn't
/// attributed to this ref. Clicking a submitter (submit button / `input`
/// `submit`|`image`) is refused up front if the guard would block its submission; a
/// submission the click still triggers (e.g. via page handlers) and the guard blocks is
/// reported as `SUBMIT_BLOCKED`. Interpret with [`check_action_result`].
pub fn click_js(target: &RefTarget, world: GuardWorld) -> String {
    format!(
        r#"(function() {{
                {bind}{prelude}
                if (!G) return "GUARD_UNAVAILABLE";
                if (G.take()) return "BLOCKED_BEFORE";
                const tag = (el.tagName || "").toUpperCase();
                const t = (el.getAttribute("type") || "").trim().toLowerCase();
                if ((tag === "BUTTON" && t !== "button" && t !== "reset")
                    || (tag === "INPUT" && (t === "submit" || t === "image"))) {{
                    if (G.check(G.owner(el), el) !== null) return "SECRET_TARGET_MISMATCH";
                }}
                el.click();
                return G.take() ? "SUBMIT_BLOCKED" : "OK";
            }})()"#,
        bind = target.bind_js(),
        prelude = guard_prelude(world),
    )
}

/// JS that submits the form owning element `idx` (or the first form), with the same
/// guard as [`click_js`]. Interpret with [`check_action_result`].
pub fn submit_js(target: Option<&RefTarget>, world: GuardWorld) -> String {
    let find_form = match target {
        Some(t) => format!(
            r#"{bind}
                const form = G.owner(el);"#,
            bind = t.bind_js()
        ),
        None => "const form = document.forms[0];".to_string(),
    };
    format!(
        r#"(function() {{{prelude}
                if (!G) return "GUARD_UNAVAILABLE";
                if (G.take()) return "BLOCKED_BEFORE";
                {find_form}
                if (!form) return "NO_FORM";
                if (G.check(form, null) !== null) return "SECRET_TARGET_MISMATCH";
                if (form.requestSubmit) form.requestSubmit(); else form.submit();
                return G.take() ? "SUBMIT_BLOCKED" : "OK";
            }})()"#,
        prelude = guard_prelude(world),
    )
}

/// Marker of the mask JS (kept for tooling that recognises it, e.g. the CDP mocks).
pub const MASK_KEY: &str = "__browserdMask";

/// Largest number of device pixels a screenshot may cover. `full_page` captures of
/// bigger pages are scaled down to fit (see `image_scale`), so a reply stays well below
/// the CDP message limit (`cdp::CDP_MAX_MESSAGE_BYTES`).
pub const MAX_CAPTURE_PIXELS: f64 = 8_000_000.0;

/// Body of [`screenshot_mask_js`] (after the guard prelude). Placeholders: `__IDXS__`,
/// `__SELECTOR__`, `__GUARD_KEY__`.
const MASK_BODY_JS: &str = r###"
    if (!G) return "GUARD_UNAVAILABLE";
    const prev = G.stashed();
    if (prev) { G.stash(null); try { prev.restore(); } catch (e) {} }
    const IDXS = __IDXS__, SELECTOR = __SELECTOR__, GK = __GUARD_KEY__, ATTR = "data-browserd-mask";
    const SKIP = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, TITLE: 1 };
    const STYLE = [
        ["color", "transparent"], ["-webkit-text-fill-color", "transparent"],
        ["-webkit-text-security", "disc"], ["text-shadow", "none"],
        ["caret-color", "transparent"], ["background-color", "#555"],
        ["background-image", "none"], ["transition", "none"], ["animation", "none"],
    ];
    // Selected text is painted with ::selection styles, which inline styles don't reach.
    // :is() takes its most specific argument's specificity (4 ids), so page rules lose.
    const SEL_CSS = ":is([" + ATTR + "], #__bm#__bm#__bm#__bm)::selection { color: transparent !important; -webkit-text-fill-color: transparent !important; background: transparent !important; text-shadow: none !important; }";
    const viewOf = (el) => (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const area = (el) => { const r = el.getBoundingClientRect(); return r.width * r.height; };
    const isPassword = (x) => x.tagName === "INPUT" && (
        String(x.getAttribute("type") || "").trim().toLowerCase() === "password"
        || String(x.type || "").toLowerCase() === "password");
    const invisible = (el) => {
        const cs = viewOf(el).getComputedStyle(el);
        return area(el) < 4 || cs.opacity === "0" || cs.visibility !== "visible" || cs.display === "none";
    };
    // Split-box code widgets: 3+ sibling inputs of maxlength 1-2.
    const otpGroup = (el) => {
        const p = el.parentElement;
        if (!p) return null;
        let n = 0;
        for (let i = 0; i < p.children.length; i++) {
            const c = p.children[i];
            if (c.tagName === "INPUT" && c.maxLength >= 1 && c.maxLength <= 2) n++;
        }
        return n >= 3 ? p : null;
    };
    // The visible widget drawing a filled field's value elsewhere: the split-box group, or
    // the nearest rendered ancestor (up to 4 levels, never form/body) of a field that
    // isn't itself visible (e.g. a hidden input behind per-digit boxes).
    const widgetOf = (el) => {
        if (!el.isConnected) return null;
        const g = otpGroup(el);
        if (g) return g;
        if (!invisible(el)) return null;
        let p = el.parentElement;
        for (let i = 0; p && i < 4; i++, p = p.parentElement) {
            const t = p.tagName;
            if (t === "BODY" || t === "HTML" || t === "FORM") return null;
            if (area(p) >= 4) return p;
        }
        return null;
    };
    // Every element to mask, and every root (document, shadow root, frame document) to watch.
    const collect = () => {
        const els = [], roots = [], seen = new Set();
        const add = (el) => { if (el && el.nodeType === 1 && !seen.has(el)) { seen.add(el); els.push(el); } };
        const addTree = (el) => { add(el); const d = el.querySelectorAll("*"); for (let i = 0; i < d.length; i++) add(d[i]); };
        const filledIn = (g) => {
            const fs = g.filled();
            for (let i = 0; i < fs.length; i++) { add(fs[i]); const w = widgetOf(fs[i]); if (w) addTree(w); }
        };
        const scanned = new Set();
        const scan = (root, g, depth) => {
            if (scanned.has(root)) return;
            scanned.add(root);
            roots.push(root);
            const xs = root.querySelectorAll("input, textarea");
            for (let i = 0; i < xs.length; i++) if (isPassword(xs[i]) || (g && g.holdsSecret(xs[i]))) add(xs[i]);
            if (g) {
                const ce = root.querySelectorAll("[contenteditable]");
                for (let i = 0; i < ce.length; i++) if (g.textHoldsSecret(ce[i].textContent || "")) add(ce[i]);
                const w = (root.ownerDocument || root).createTreeWalker(root, 4);
                for (let n = w.nextNode(); n; n = w.nextNode()) {
                    const p = n.parentElement || (n.parentNode && n.parentNode.host) || null;
                    if (!p || SKIP[p.tagName]) continue;
                    if (g.textHoldsSecret(n.data)) add(p);
                }
            }
            if (depth >= 8) return;
            const all = root.querySelectorAll("*");
            for (let i = 0; i < all.length; i++) {
                const el = all[i];
                if (el.shadowRoot) scan(el.shadowRoot, g, depth + 1);
                if (el.tagName === "IFRAME" || el.tagName === "FRAME") {
                    let d = null, fg = null;
                    try { d = el.contentDocument; fg = d && el.contentWindow[GK]; } catch (e) { d = null; }
                    if (d) {
                        if (fg) { filledIn(fg); const rs = fg.roots(); for (let j = 0; j < rs.length; j++) scan(rs[j], fg, depth + 1); }
                        scan(d, fg || null, depth + 1);
                    }
                }
            }
        };
        filledIn(G);
        const refs = [];
        { const all = document.querySelectorAll(SELECTOR); for (let i = 0; i < all.length; i++) if (!all[i].closest("svg")) refs.push(all[i]); }
        for (let i = 0; i < IDXS.length; i++) add(refs[IDXS[i]]);
        scan(document, G, 0);
        // Closed shadow roots are only reachable through the guard.
        const rs = G.roots();
        for (let i = 0; i < rs.length; i++) scan(rs[i], G, 1);
        return { els: els, roots: roots };
    };
    const saved = [], masked = new Set(), sheets = [];
    let obs = null, tampered = false;
    const isMasked = (el) => {
        if (!el.isConnected) return true;
        if (el.getAttribute(ATTR) === null) return false;
        const f = viewOf(el).getComputedStyle(el).getPropertyValue("-webkit-text-fill-color");
        return f === "rgba(0, 0, 0, 0)" || f === "transparent";
    };
    const maskEl = (el) => {
        if (masked.has(el)) return;
        masked.add(el);
        saved.push([el, el.getAttribute("style")]);
        el.setAttribute(ATTR, "");
        for (let i = 0; i < STYLE.length; i++) el.style.setProperty(STYLE[i][0], STYLE[i][1], "important");
    };
    const restore = () => {
        if (obs) { obs.disconnect(); obs = null; }
        for (let i = saved.length - 1; i >= 0; i--) {
            const el = saved[i][0], st = saved[i][1];
            try {
                // Setting the attribute first flushes Chromium's pending inline-style sync,
                // which would otherwise leave `style=""` behind after the removal.
                el.setAttribute("style", st === null ? "" : st);
                if (st === null) el.removeAttribute("style");
                el.removeAttribute(ATTR);
            } catch (e) {}
        }
        for (let i = 0; i < sheets.length; i++) { try { sheets[i].remove(); } catch (e) {} }
        const n = saved.length;
        saved.length = 0;
        sheets.length = 0;
        masked.clear();
        return n;
    };
    // Still safe to show: every masked element still masked, and nothing new to mask.
    const clean = () => {
        const c = collect();
        for (let i = 0; i < c.els.length; i++) if (!masked.has(c.els[i]) || !isMasked(c.els[i])) return false;
        for (let i = 0; i < saved.length; i++) if (!isMasked(saved[i][0])) return false;
        return true;
    };
    const check = () => { try { if (!clean()) tampered = true; } catch (e) { tampered = true; } };
    try {
        const c = collect();
        for (let i = 0; i < c.els.length; i++) maskEl(c.els[i]);
        const sheetRoots = new Set();
        for (let i = 0; i < saved.length; i++) sheetRoots.add(saved[i][0].getRootNode());
        sheetRoots.forEach((r) => {
            const doc = r.ownerDocument || r;
            const st = doc.createElement("style");
            st.textContent = SEL_CSS;
            const parent = r.nodeType === 9 ? (r.head || r.documentElement) : r;
            if (parent) { parent.appendChild(st); sheets.push(st); }
        });
        for (let i = 0; i < saved.length; i++) if (!isMasked(saved[i][0])) throw new Error("mask not applied");
        // Mutation records are delivered at the microtask checkpoint that ends every
        // task, i.e. before the page can render again: any DOM change that unmasks a
        // field or adds secret content during the capture is seen, even if undone later.
        obs = new MutationObserver(check);
        for (let i = 0; i < c.roots.length; i++) {
            obs.observe(c.roots[i], { subtree: true, childList: true, characterData: true, attributes: true });
        }
        G.stash(Object.freeze({
            verify: () => { if (obs && obs.takeRecords().length) check(); check(); return tampered ? "TAMPERED" : "VERIFIED"; },
            restore: restore,
        }));
        return "MASKED:" + saved.length;
    } catch (e) {
        restore();
        return "MASK_FAILED";
    }
"###;

/// JS that hides every secret before `Page.captureScreenshot`:
/// - every password input (by attribute or live `type`);
/// - every element the in-page guard saw a `fill_secret` go into (even if page JS has
///   since turned it into `type="text"`), and the fields at `secret_idxs` (the refs
///   browserd tracks as secret-filled);
/// - every input / textarea holding a filled value (re-rendered copies), every
///   `contenteditable` whose text holds one, and the parent of every text node that
///   equals a filled value or contains one of 8+ characters (e.g. a "show password"
///   mirror or a confirmation page echoing it);
/// - the widget drawing a filled field elsewhere: a split-box code group (3+ sibling
///   inputs of `maxlength` 1-2), or the nearest rendered ancestor of a filled field that
///   isn't visible itself (a hidden input behind per-digit boxes).
///
/// Covers the main document, open and closed shadow roots (closed ones via the guard's
/// `roots()`, handed to it over CDP first) and same-origin frames. Cross-origin frames
/// are not reachable (browserd never fills secrets into them). Runs in the guard's
/// isolated world ([`GUARD_WORLD`]), as do [`SCREENSHOT_VERIFY_JS`] and
/// [`SCREENSHOT_UNMASK_JS`], so page script can't reach the stashed mask or fake the
/// verify step.
///
/// Each element gets inline `!important` styles that make its text, caret and dots
/// transparent over an opaque grey box (plus a `::selection` override), verified with
/// `getComputedStyle`. A `MutationObserver` then watches every scanned root until
/// [`SCREENSHOT_VERIFY_JS`] runs after the capture. Returns `MASKED:<n>`; anything else
/// (including an exception) means masking failed and the screenshot must not be taken
/// (see [`check_mask_result`]). On failure it restores whatever it had already masked.
///
/// Not covered: secrets drawn into a canvas or image, a value copied into an unmasked
/// field only by setting its `.value` property and removed again before the verify
/// step (no DOM mutation), and a code split across per-digit boxes that no filled
/// field sits next to.
pub fn screenshot_mask_js(secret_idxs: &[usize]) -> String {
    let idxs = serde_json::to_string(secret_idxs).unwrap_or_else(|_| "[]".to_string());
    let body = MASK_BODY_JS
        .replace("__IDXS__", &idxs)
        .replace("__SELECTOR__", &format!("{INTERACTIVE_SELECTOR:?}"))
        .replace("__GUARD_KEY__", &format!("{GUARD_KEY:?}"));
    format!(
        "(function() {{ /* {MASK_KEY} */{prelude}{body}}})()",
        prelude = guard_prelude(GuardWorld::Isolated)
    )
}

/// JS run after `Page.captureScreenshot` and before [`SCREENSHOT_UNMASK_JS`]: `VERIFIED`
/// only if every masked element stayed masked and nothing new needing a mask appeared
/// since [`screenshot_mask_js`] (checked now and at every DOM mutation in between).
/// Interpret with [`check_verify_result`].
pub const SCREENSHOT_VERIFY_JS: &str = r#"(function() {
    const G = window["__browserdGuard"];
    const S = G && G.stashed();
    if (!S) return "NO_MASK";
    try { return S.verify(); } catch (e) { return "TAMPERED"; }
})()"#;

/// JS restoring everything [`screenshot_mask_js`] changed. Returns `UNMASKED:<n>`, or
/// `NONE` when nothing was masked.
pub const SCREENSHOT_UNMASK_JS: &str = r#"(function() {
    const G = window["__browserdGuard"];
    const S = G && G.stashed();
    if (!S) return "NONE";
    G.stash(null);
    return "UNMASKED:" + S.restore();
})()"#;

/// Map the [`screenshot_mask_js`] result to the number of masked elements. Anything but
/// `MASKED:<n>` fails closed: the screenshot is refused.
pub fn check_mask_result(res: &str) -> Result<u64> {
    res.strip_prefix("MASKED:")
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| {
            BrowserError::SecurityViolation(
                "could not mask password / secret fields on the page; screenshot refused"
                    .to_string(),
            )
        })
}

/// Map the [`SCREENSHOT_VERIFY_JS`] result: anything but `VERIFIED` means the image may
/// show a secret, so it is discarded.
pub fn check_verify_result(res: &str) -> Result<()> {
    if res == "VERIFIED" {
        Ok(())
    } else {
        Err(BrowserError::SecurityViolation(
            "the page changed masked or secret content while the screenshot was taken; screenshot discarded"
                .to_string(),
        ))
    }
}

/// JS resolving once the document has had no DOM mutation for 250 ms, or after 2 s at
/// the latest (`QUIET` / `BUSY`). Run in the guard's isolated world between masked
/// capture attempts, so a framework that re-renders a form (e.g. Angular) can finish
/// before browserd masks again. Only ever delays; never changes the page.
pub const DOM_SETTLE_JS: &str = r#"new Promise((resolve) => {
    const QUIET_MS = 250, MAX_MS = 2000;
    let quiet = null, cap = null, obs = null;
    const done = (r) => {
        if (obs) obs.disconnect();
        clearTimeout(quiet);
        clearTimeout(cap);
        resolve(r);
    };
    const arm = () => { clearTimeout(quiet); quiet = setTimeout(() => done("QUIET"), QUIET_MS); };
    try {
        obs = new MutationObserver(arm);
        obs.observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
    } catch (e) {}
    arm();
    cap = setTimeout(() => done("BUSY"), MAX_MS);
})"#;

/// JS returning the page's CSS pixel metrics as JSON (`w`, `h`, `dpr`, `sx`, `sy`, the
/// scrollable size `dw` / `dh`, and `href`).
pub const PAGE_METRICS_JS: &str = r#"(function() {
    const d = document.documentElement, b = document.body;
    const vw = window.innerWidth || 0, vh = window.innerHeight || 0;
    return JSON.stringify({
        w: vw, h: vh, dpr: window.devicePixelRatio || 1,
        sx: window.scrollX || 0, sy: window.scrollY || 0,
        dw: Math.max(vw, d ? d.scrollWidth : 0, b ? b.scrollWidth : 0),
        dh: Math.max(vh, d ? d.scrollHeight : 0, b ? b.scrollHeight : 0),
        href: String(location.href),
    });
})()"#;

/// Body of [`click_at_check_js`]; placeholders `__X__`, `__Y__`, `__GUARD_KEY__`.
const CLICK_AT_CHECK_BODY_JS: &str = r#"
    if (!G) return "GUARD_UNAVAILABLE";
    if (G.take()) return "BLOCKED_BEFORE";
    const GK = __GUARD_KEY__;
    let X = __X__, Y = __Y__, doc = document, g = G, el = null;
    for (let depth = 0; depth < 8; depth++) {
        el = doc.elementFromPoint(X, Y);
        for (let i = 0; el && el.shadowRoot && i < 32; i++) {
            const inner = el.shadowRoot.elementFromPoint(X, Y);
            if (!inner || inner === el) break;
            el = inner;
        }
        if (!el || (el.tagName !== "IFRAME" && el.tagName !== "FRAME")) break;
        // Same-origin frame: continue in its document with frame-relative coordinates
        // and its own guard. A cross-origin frame (e.g. a CAPTCHA widget) stops here.
        let d = null, fg = null;
        try { d = el.contentDocument; fg = d && el.contentWindow[GK]; } catch (e) { d = null; }
        if (!d) break;
        const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
        X -= r.left + el.clientLeft + (parseFloat(cs.paddingLeft) || 0);
        Y -= r.top + el.clientTop + (parseFloat(cs.paddingTop) || 0);
        doc = d;
        g = fg || null;
        el = null;
    }
    if (!el || !el.closest || !g) return "OK";
    const isSubmitter = (b) => {
        if (!b) return false;
        const tag = (b.tagName || "").toUpperCase();
        const t = (b.getAttribute("type") || "").trim().toLowerCase();
        return (tag === "BUTTON" && t !== "button" && t !== "reset")
            || (tag === "INPUT" && (t === "submit" || t === "image"));
    };
    const cands = [el.closest("button, input")];
    const label = el.closest("label");
    if (label) cands.push(label.control);
    for (let i = 0; i < cands.length; i++) {
        const b = cands[i];
        if (isSubmitter(b) && g.check(g.owner(b), b) !== null) return "SECRET_TARGET_MISMATCH";
    }
    return "OK";
"#;

/// JS run before `click_at(x, y)` dispatches mouse events: the same guard checks as
/// [`click_js`] for whatever is at that point. If the element under `(x, y)` is (or is
/// inside) a submit button, or a `<label>` whose control is one, and the guard would
/// block that submission, the click is refused (`SECRET_TARGET_MISMATCH`). Open shadow
/// roots and same-origin frames are descended (checked with the frame's own guard); a
/// cross-origin frame (e.g. a reCAPTCHA widget) is just an `<iframe>` element here, so
/// clicks inside it are allowed. Interpret with [`check_action_result`].
pub fn click_at_check_js(x: f64, y: f64) -> String {
    let body = CLICK_AT_CHECK_BODY_JS
        .replace("__X__", &x.to_string())
        .replace("__Y__", &y.to_string())
        .replace("__GUARD_KEY__", &format!("{GUARD_KEY:?}"));
    format!(
        "(function() {{{prelude}{body}}})()",
        prelude = guard_prelude(GuardWorld::Isolated)
    )
}

/// Like [`GUARD_VIOLATION_JS`], but also collects submissions blocked by the guards of
/// same-origin frames (a click can land in one, or a filled field be moved into one).
/// Interpret with [`check_guard_violation`].
pub const FRAMES_GUARD_VIOLATION_JS: &str = r#"(function() {
    let n = 0;
    const walk = (w, depth) => {
        try { const g = w["__browserdGuard"]; if (g) n += g.take(); } catch (e) { return; }
        if (depth >= 8) return;
        let fs = null;
        try { fs = w.frames; } catch (e) { return; }
        for (let i = 0; i < fs.length; i++) walk(fs[i], depth + 1);
    };
    walk(window, 0);
    return n ? "BLOCKED:" + n : "NONE";
})()"#;

/// 403 message for a submission the page itself made and the guard blocked. It names
/// no origin: script could have chosen it, e.g. put the secret in a hostname that URL
/// parsing then lowercases or punycodes past the scrubber.
const PAGE_SUBMIT_BLOCKED: &str = "the page tried to submit a form holding a filled secret to an origin it was not approved for; the submission was blocked";

fn stale_ref(ref_id: String) -> BrowserError {
    BrowserError::InvalidAction {
        ref_id,
        reason: "stale ref: the live element no longer matches the snapshot; take a new snapshot"
            .to_string(),
    }
}

/// Map the [`click_js`] / [`submit_js`] result to an error. Only `"OK"` is success.
pub fn check_action_result(ref_id: Option<&str>, res: &str) -> Result<()> {
    let ref_id = ref_id.unwrap_or("<none>").to_string();
    match res {
        "OK" => Ok(()),
        "NOT_FOUND" => Err(BrowserError::ElementNotFound(ref_id)),
        "STALE_REF" => Err(stale_ref(ref_id)),
        "NO_FORM" => Err(BrowserError::InvalidAction {
            ref_id,
            reason: "no form found to submit".to_string(),
        }),
        "SECRET_TARGET_MISMATCH" => Err(BrowserError::SecurityViolation(format!(
            "{ref_id} would submit a filled secret to an origin it was not approved for; not submitted"
        ))),
        "SUBMIT_BLOCKED" => Err(BrowserError::SecurityViolation(format!(
            "acting on {ref_id} triggered a submission of a filled secret to an origin it was not approved for; the submission was blocked"
        ))),
        "BLOCKED_BEFORE" => Err(BrowserError::SecurityViolation(format!(
            "{PAGE_SUBMIT_BLOCKED}; {ref_id} was not acted on"
        ))),
        "GUARD_UNAVAILABLE" => Err(BrowserError::SecurityViolation(
            "the in-page secret submission guard could not be installed; action refused"
                .to_string(),
        )),
        _ => Err(BrowserError::Internal(format!(
            "unexpected result acting on {ref_id}; page state unknown"
        ))),
    }
}

/// JS returning how many submissions the in-page guard blocked since the last call
/// (and resetting the count): `"NONE"`, or `"BLOCKED:<n>"`.
pub const GUARD_VIOLATION_JS: &str = r#"(function() {
    const G = window["__browserdGuard"];
    const n = G ? G.take() : 0;
    return n ? "BLOCKED:" + n : "NONE";
})()"#;

/// Map the [`GUARD_VIOLATION_JS`] result to an error: a blocked submission is reported
/// as a 403 on the action after it happened (it was already cancelled in the page).
/// Only a `BLOCKED:` result is a violation; anything else (e.g. `NONE`) is not.
pub fn check_guard_violation(res: &str) -> Result<()> {
    if res.starts_with("BLOCKED:") {
        Err(BrowserError::SecurityViolation(
            PAGE_SUBMIT_BLOCKED.to_string(),
        ))
    } else {
        Ok(())
    }
}

/// Map the [`inject_value_js`] result to an error. Any guard failure is a security
/// violation (403): the secret was not set.
pub fn check_inject_result(ref_id: &str, res: &str) -> Result<()> {
    match res {
        "NOT_FOUND" => Err(BrowserError::ElementNotFound(ref_id.to_string())),
        "STALE_REF" => Err(stale_ref(ref_id.to_string())),
        "ORIGIN_MISMATCH" => Err(BrowserError::SecurityViolation(format!(
            "live page or form origin for {ref_id} no longer matches the snapshot; secret not filled"
        ))),
        "TYPE_MISMATCH" => Err(BrowserError::SecurityViolation(format!(
            "live element type for {ref_id} no longer matches the snapshot; secret not filled"
        ))),
        "FORMACTION_MISMATCH" => Err(BrowserError::SecurityViolation(format!(
            "a formaction on the form of {ref_id} targets another origin; secret not filled"
        ))),
        "NOT_FILLABLE" => Err(BrowserError::SecurityViolation(format!(
            "live element {ref_id} cannot receive a secret; secret not filled"
        ))),
        "GUARD_UNAVAILABLE" => Err(BrowserError::SecurityViolation(format!(
            "the in-page secret submission guard could not be installed; {ref_id} not filled"
        ))),
        "OK" => Ok(()),
        _ => Err(BrowserError::Internal(format!(
            "unexpected result filling {ref_id}; value state unknown"
        ))),
    }
}

/// `Network.setExtraHTTPHeaders` params carrying only `[defaults]` headers, which go to
/// every request. Per-domain headers are added by [`start_domain_header_interceptor`].
pub fn default_extra_headers_params(config: &Config) -> Value {
    let mut defaults: Vec<(&String, &String)> = config.defaults.headers.iter().collect();
    defaults.sort();
    let hdr_map: serde_json::Map<String, Value> = defaults
        .into_iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    json!({ "headers": Value::Object(hdr_map) })
}

/// Intercepts requests with the Fetch domain for two jobs:
///
/// - Per-domain `headers` (beyond `[defaults]`) must only reach matching hosts, never
///   third-party subresources, so they're added per request URL. Interception for them
///   is scoped to the hosts that define headers.
/// - With a [`NavGuard`] (Chromium), once it is armed by a secret fill (see
///   [`enable_request_interception`]), every navigation request is checked and aborted
///   if it would carry a filled secret elsewhere.
///
/// Events arrive on a lossless dedicated stream, and every paused request is always
/// resumed or failed (concurrently, see [`resume_paused_request`]), so a slow or
/// failing path can't stall a page load. `session_id` is `None` for browser-level
/// interception, which covers every target (Chromium: popups included).
///
/// Returns `None` when there is nothing to intercept (no domain defines headers and no
/// `nav` guard) or the engine rejects `Fetch.enable` (in which case per-domain headers
/// are simply not sent).
pub async fn start_request_interceptor(
    client: &Arc<CdpClient>,
    session_id: Option<String>,
    config: &Arc<Config>,
    nav: Option<Arc<NavGuard>>,
) -> Option<tokio::task::JoinHandle<()>> {
    let patterns = fetch_patterns_for_header_domains(config);
    if patterns.is_empty() && nav.is_none() {
        return None;
    }
    let mut paused = client.subscribe_fetch_paused();
    if !patterns.is_empty() {
        if let Err(e) = client
            .call_with_session(
                "Fetch.enable",
                json!({ "patterns": patterns }),
                session_id.as_deref(),
            )
            .await
        {
            tracing::warn!(error = %e, "Fetch.enable failed; per-domain headers will not be sent");
            // Without a navigation guard there is nothing else to intercept for.
            nav.as_ref()?;
        }
    }
    let client = Arc::clone(client);
    let config = Arc::clone(config);
    Some(tokio::spawn(async move {
        while let Some(ev) = paused.recv().await {
            let Some(request_id) = ev.params.get("requestId").cloned() else {
                continue;
            };
            let client = Arc::clone(&client);
            let sid = session_id.clone();
            if let Some(nav) = nav.as_ref().filter(|n| n.is_armed()) {
                let is_nav =
                    ev.params.get("resourceType").and_then(Value::as_str) == Some("Document");
                let url = ev
                    .params
                    .pointer("/request/url")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if is_nav
                    && nav.check(url, &nav_guard::Body::from_paused(&ev.params))
                        != nav_guard::Verdict::Allow
                {
                    tokio::spawn(async move {
                        abort_paused_request(&client, sid.as_deref(), request_id).await;
                    });
                    continue;
                }
            }
            let params = continue_params(&config, request_id.clone(), &ev.params);
            tokio::spawn(async move {
                resume_paused_request(&client, sid.as_deref(), request_id, params).await;
            });
        }
    }))
}

/// (Re-)enable Fetch interception with the per-domain header patterns plus, once a
/// secret was filled, every navigation request ([`start_request_interceptor`] must be
/// running for the same `session_id`). An error means navigations are not checked.
pub async fn enable_request_interception(
    client: &CdpClient,
    session_id: Option<&str>,
    config: &Config,
) -> Result<()> {
    let mut patterns = fetch_patterns_for_header_domains(config);
    patterns
        .push(json!({ "urlPattern": "*", "resourceType": "Document", "requestStage": "Request" }));
    client
        .call_with_session("Fetch.enable", json!({ "patterns": patterns }), session_id)
        .await
        .map(|_| ())
}

/// Abort a paused navigation: `Aborted` cancels it without an error page, so the page
/// that started it stays. Logs carry no URL.
async fn abort_paused_request(client: &CdpClient, sid: Option<&str>, request_id: Value) {
    tracing::warn!("navigation carrying a filled secret to an unapproved origin aborted");
    if client
        .call_with_session(
            "Fetch.failRequest",
            json!({ "requestId": request_id, "errorReason": "Aborted" }),
            sid,
        )
        .await
        .is_err()
    {
        tracing::warn!("Fetch.failRequest failed; the paused navigation stays paused");
    }
}

/// Continue a paused request; never leaves it paused. If the engine rejects the
/// header override, retry a plain continue (request goes out without the per-domain
/// headers), and as a last resort fail it. Logs carry no URL, header or error text,
/// since engine error messages may echo parameters.
async fn resume_paused_request(
    client: &CdpClient,
    sid: Option<&str>,
    request_id: Value,
    params: Value,
) {
    let with_headers = params.get("headers").is_some();
    if client
        .call_with_session("Fetch.continueRequest", params, sid)
        .await
        .is_ok()
    {
        return;
    }
    if with_headers {
        tracing::warn!(
            "Fetch.continueRequest with per-domain headers failed; continuing without them"
        );
        if client
            .call_with_session(
                "Fetch.continueRequest",
                json!({ "requestId": request_id }),
                sid,
            )
            .await
            .is_ok()
        {
            return;
        }
    }
    tracing::warn!("Fetch.continueRequest failed; failing the paused request");
    if client
        .call_with_session(
            "Fetch.failRequest",
            json!({ "requestId": request_id, "errorReason": "Failed" }),
            sid,
        )
        .await
        .is_err()
    {
        tracing::warn!("Fetch.failRequest failed; paused request may time out");
    }
}

/// `Fetch.enable` patterns covering every host whose domain profile defines headers
/// (exact host, or `*.suffix` / `.suffix` including the apex), with or without a port.
/// Patterns are only a filter; header selection re-parses the real request host.
fn fetch_patterns_for_header_domains(config: &Config) -> Vec<Value> {
    let mut hosts: Vec<String> = Vec::new();
    for (key, profile) in &config.domains {
        if profile.headers.is_empty() {
            continue;
        }
        let key = key.to_ascii_lowercase();
        match key.strip_prefix("*.").or_else(|| key.strip_prefix('.')) {
            Some(suffix) => {
                hosts.push(suffix.to_string());
                hosts.push(format!("*.{suffix}"));
            }
            None => hosts.push(key),
        }
    }
    hosts.sort();
    hosts.dedup();
    hosts
        .iter()
        .flat_map(|h| [format!("*://{h}/*"), format!("*://{h}:*/*")])
        .map(|p| json!({ "urlPattern": p, "requestStage": "Request" }))
        .collect()
}

/// `Fetch.continueRequest` params: always resumes the request, adding the matched
/// domain's headers when the request URL's host has any.
fn continue_params(config: &Config, request_id: Value, paused: &Value) -> Value {
    let mut params = json!({ "requestId": request_id });
    let extra = paused
        .pointer("/request/url")
        .and_then(|v| v.as_str())
        .and_then(|u| Url::parse(u).ok())
        .map(|u| domain_only_headers(config, u.host_str().unwrap_or("")))
        .unwrap_or_default();
    if extra.is_empty() {
        return params;
    }
    let mut merged: Vec<(String, String)> = paused
        .pointer("/request/headers")
        .and_then(|h| h.as_object())
        .map(|h| {
            h.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    for (k, v) in extra {
        merged.retain(|(mk, _)| !mk.eq_ignore_ascii_case(&k));
        merged.push((k, v));
    }
    params["headers"] = Value::Array(
        merged
            .into_iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect(),
    );
    params
}

/// Headers a matched `[domains."..."]` profile adds on top of `[defaults]`.
fn domain_only_headers(config: &Config, host: &str) -> Vec<(String, String)> {
    if host.is_empty() {
        return Vec::new();
    }
    config
        .resolve_domain(host)
        .headers
        .into_iter()
        .filter(|(k, v)| config.defaults.headers.get(k) != Some(v))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distiller::distill_html;
    use std::collections::{HashMap, HashSet};

    fn target(idx: usize) -> RefTarget {
        RefTarget {
            idx,
            kind: "button",
            name: None,
        }
    }

    #[test]
    fn ref_target_checks_the_live_element_and_skips_svg() {
        let url = Url::parse("https://site.test/").unwrap();
        let snap = snapshot(
            &url,
            r#"<svg><g role="option" aria-haspopup="true"></g></svg>
               <button name="keep">Keep</button><a href="/x">x</a>"#,
        );
        let t = RefTarget::resolve(Some(&snap), "@1").unwrap();
        assert_eq!(
            (t.idx, t.kind, t.name.as_deref()),
            (0, "button", Some("keep"))
        );
        let js = click_js(&t, GuardWorld::Isolated);
        assert!(js.contains(r#"if (!all[i].closest("svg")) els.push(all[i]);"#));
        assert!(js.contains(r#"const x = {"kind":"button","name":"keep"};"#));
        assert!(js.contains(r#"if (!ok) return "STALE_REF";"#));
        assert_eq!(RefTarget::resolve(Some(&snap), "@2").unwrap().kind, "link");
        // Unknown ref or no snapshot: refused, never acted on by index alone.
        for (s, r) in [(Some(&snap), "@3"), (None, "@1")] {
            assert!(matches!(
                RefTarget::resolve(s, r),
                Err(BrowserError::ElementNotFound(_))
            ));
        }
        assert!(matches!(
            check_action_result(Some("@1"), "STALE_REF"),
            Err(BrowserError::InvalidAction { .. })
        ));
        assert!(matches!(
            check_inject_result("@1", "STALE_REF"),
            Err(BrowserError::InvalidAction { .. })
        ));
        assert!(
            screenshot_mask_js(&[]).contains(r#"if (!all[i].closest("svg")) refs.push(all[i]);"#)
        );
    }

    fn snapshot(url: &Url, html: &str) -> DomSnapshot {
        distill_html(url, html, &HashMap::new(), &HashSet::new()).snapshot
    }

    #[test]
    fn guard_resolves_origins_and_element_type_from_snapshot() {
        let url = Url::parse("https://site.test/login").unwrap();
        let snap = snapshot(
            &url,
            r#"<form action="https://auth.site.test/do"><input type="PASSWORD"><input></form>
               <textarea></textarea><select><option>a</option></select><input type="checkbox">"#,
        );
        let g = SecretFillGuard::from_snapshot(&url, &snap, "@1").unwrap();
        assert_eq!(g.page_origin, "https://site.test");
        assert_eq!(g.form_origin.as_deref(), Some("https://auth.site.test"));
        assert_eq!(g.element_type, "password");
        let g = SecretFillGuard::from_snapshot(&url, &snap, "@2").unwrap();
        assert_eq!(g.element_type, "text");
        let g = SecretFillGuard::from_snapshot(&url, &snap, "@3").unwrap();
        assert_eq!((g.form_origin, g.element_type.as_str()), (None, "textarea"));
        assert!(matches!(
            SecretFillGuard::from_snapshot(&url, &snap, "@4"),
            Err(BrowserError::InvalidAction { .. })
        ));
        assert!(matches!(
            SecretFillGuard::from_snapshot(&url, &snap, "@5"),
            Err(BrowserError::InvalidAction { .. })
        ));
        assert!(matches!(
            SecretFillGuard::from_snapshot(&url, &snap, "@9"),
            Err(BrowserError::ElementNotFound(_))
        ));
    }

    #[test]
    fn guard_is_embedded_in_fill_js_and_failures_are_security_violations() {
        let url = Url::parse("https://site.test/login").unwrap();
        let snap = snapshot(&url, r#"<form><input type="password"></form>"#);
        let g = SecretFillGuard::from_snapshot(&url, &snap, "@1").unwrap();
        let js = inject_value_js(&target(0), "pw", Some(&g), GuardWorld::Main).unwrap();
        assert!(js.contains(
            r#"const g = {"form":"https://site.test","page":"https://site.test","type":"password"};"#
        ));
        assert!(inject_value_js(&target(0), "v", None, GuardWorld::Isolated)
            .unwrap()
            .contains("const g = null;"));

        for code in [
            "ORIGIN_MISMATCH",
            "TYPE_MISMATCH",
            "FORMACTION_MISMATCH",
            "NOT_FILLABLE",
        ] {
            assert!(matches!(
                check_inject_result("@1", code),
                Err(BrowserError::SecurityViolation(_))
            ));
        }
        assert!(matches!(
            check_inject_result("@1", "NOT_FOUND"),
            Err(BrowserError::ElementNotFound(_))
        ));
        assert!(check_inject_result("@1", "OK").is_ok());
        // Anything else (e.g. a non-string result read back as "") is not a success.
        for unknown in ["", "ok", "undefined"] {
            assert!(matches!(
                check_inject_result("@1", unknown),
                Err(BrowserError::Internal(_))
            ));
        }
    }

    #[test]
    fn opaque_form_action_is_a_security_violation() {
        let url = Url::parse("https://site.test/login").unwrap();
        let snap = snapshot(
            &url,
            r#"<form action="javascript:steal()"><input type="password"></form>"#,
        );
        assert!(matches!(
            SecretFillGuard::from_snapshot(&url, &snap, "@1"),
            Err(BrowserError::SecurityViolation(_))
        ));
    }

    #[test]
    fn action_results_map_secret_target_mismatch_to_403() {
        assert!(matches!(
            check_action_result(Some("@4"), "SECRET_TARGET_MISMATCH"),
            Err(BrowserError::SecurityViolation(_))
        ));
        assert!(matches!(
            check_action_result(None, "NO_FORM"),
            Err(BrowserError::InvalidAction { .. })
        ));
        assert!(matches!(
            check_action_result(Some("@9"), "NOT_FOUND"),
            Err(BrowserError::ElementNotFound(_))
        ));
        assert!(matches!(
            check_action_result(Some("@4"), "SUBMIT_BLOCKED"),
            Err(BrowserError::SecurityViolation(_))
        ));
        assert!(matches!(
            check_action_result(Some("@4"), "GUARD_UNAVAILABLE"),
            Err(BrowserError::SecurityViolation(_))
        ));
        assert!(check_action_result(Some("@4"), "OK").is_ok());
        // Only the known results: anything else is not a success.
        for unknown in ["", "ok", "undefined", "SECRET_TARGET"] {
            assert!(matches!(
                check_action_result(Some("@4"), unknown),
                Err(BrowserError::Internal(_))
            ));
        }
        assert!(click_js(&target(3), GuardWorld::Main).contains("const el = els[3];"));
        assert!(submit_js(None, GuardWorld::Isolated).contains("document.forms[0]"));
    }

    #[test]
    fn guard_is_installed_lazily_only_in_the_main_world() {
        let url = Url::parse("https://site.test/login").unwrap();
        let snap = snapshot(&url, r#"<form><input type="password"></form>"#);
        let g = SecretFillGuard::from_snapshot(&url, &snap, "@1").unwrap();
        let bind = format!("const G = window[{GUARD_KEY:?}];");
        for world in [GuardWorld::Main, GuardWorld::Isolated] {
            let fill = inject_value_js(&target(0), "pw", Some(&g), world).unwrap();
            for js in [
                fill.as_str(),
                &click_js(&target(0), world),
                &submit_js(Some(&target(0)), world),
                &submit_js(None, world),
            ] {
                assert!(js.contains(&bind));
                assert!(js.contains("if (!G) return \"GUARD_UNAVAILABLE\";"));
                // Main world: installed if missing. Isolated world: never (fails closed).
                assert_eq!(js.contains(GUARD_BOOTSTRAP_JS), world == GuardWorld::Main);
                assert!(!js.contains(ISOLATED_GUARD_JS));
                assert!(!js.contains("const ISOLATED = true"));
            }
            assert!(fill.contains(r#"G.record(el, g.form, "pw");"#));
        }
        // Chromium-only JS always runs in the isolated world.
        for js in [screenshot_mask_js(&[]), click_at_check_js(1.0, 2.0)] {
            assert!(js.contains(&bind) && !js.contains("const ISOLATED ="));
        }
    }

    #[test]
    fn guard_variants_differ_only_in_the_world_flag() {
        assert!(GUARD_BOOTSTRAP_JS.starts_with("(function () {\n    const ISOLATED = false;"));
        assert!(ISOLATED_GUARD_JS.starts_with("(function () {\n    const ISOLATED = true;"));
        assert_eq!(
            GUARD_BOOTSTRAP_JS.replacen("ISOLATED = false", "ISOLATED = true", 1),
            ISOLATED_GUARD_JS
        );
        // Page-world wrappers only outside the isolated world; listeners in both.
        assert!(GUARD_BOOTSTRAP_JS.contains("if (!ISOLATED) {"));
        assert!(GUARD_BOOTSTRAP_JS.contains(r#"apply(addEL, W, ["submit", onSubmit, true]);"#));
        assert!(GUARD_BOOTSTRAP_JS.contains(r#"apply(addEL, W, ["formdata", onFormData, true]);"#));
        assert!(GUARD_BOOTSTRAP_JS.contains("addRoot: ISOLATED ?"));
        // A refused `formdata` is emptied and marked for the navigation check.
        assert!(GUARD_BOOTSTRAP_JS.contains(&format!("MARKER = {BLOCK_MARKER:?}")));
        assert!(
            GUARD_BOOTSTRAP_JS.contains("apply(fdAppend, fd, [popup ? REPORT : MARKER, \"1\"])")
        );
        assert!(GUARD_BOOTSTRAP_JS.contains(&format!("REPORT = {BLOCK_MARKER_REPORT:?}")));
        assert!(BLOCK_MARKER_REPORT.starts_with(BLOCK_MARKER));
        // Fills of same-origin ancestors and the opener count in every frame.
        assert!(GUARD_BOOTSTRAP_JS.contains("W.parent") && GUARD_BOOTSTRAP_JS.contains("W.opener"));
        // The document and location are read live (a reused window keeps the guard).
        assert!(
            !GUARD_BOOTSTRAP_JS.contains("D = document")
                && !GUARD_BOOTSTRAP_JS.contains("L = location")
        );
    }

    #[test]
    fn blocked_submissions_are_reported_as_403() {
        assert!(check_guard_violation("NONE").is_ok());
        // Only an explicit BLOCKED: result is a violation.
        assert!(check_guard_violation("").is_ok());
        assert!(check_guard_violation("OK").is_ok());
        assert!(matches!(
            check_guard_violation("BLOCKED:2"),
            Err(BrowserError::SecurityViolation(_))
        ));
        assert!(matches!(
            check_action_result(Some("@4"), "BLOCKED_BEFORE"),
            Err(BrowserError::SecurityViolation(_))
        ));
    }

    #[test]
    fn screenshot_mask_js_covers_secret_fields_and_fails_closed() {
        let js = screenshot_mask_js(&[1, 4]);
        assert!(
            !js.contains(GUARD_BOOTSTRAP_JS),
            "never installs the guard (isolated world)"
        );
        assert!(js.contains("if (!G) return \"GUARD_UNAVAILABLE\";"));
        assert!(js.contains("const IDXS = [1,4], SELECTOR = "));
        assert!(
            !js.contains("__IDXS__")
                && !js.contains("__SELECTOR__")
                && !js.contains("__GUARD_KEY__")
        );
        for needle in [
            "filledIn(G)",
            "g.holdsSecret(xs[i])",
            "\"password\"",
            "shadowRoot",
            "contentDocument",
            // text copies, contenteditable, closed shadow roots, split-box widgets
            "createTreeWalker(root, 4)",
            "g.textHoldsSecret(n.data)",
            "[contenteditable]",
            "G.roots()",
            "otpGroup(el)",
            "::selection",
            // watched until the post-capture verify
            "new MutationObserver(check)",
            "G.stash(Object.freeze({",
        ] {
            assert!(js.contains(needle), "{needle}");
        }
        // Masking is verified and undone on any failure.
        assert!(js.contains("getComputedStyle") && js.contains("return \"MASK_FAILED\";"));
        assert!(js.contains(MASK_KEY));
        assert!(
            SCREENSHOT_UNMASK_JS.contains("G.stash(null)")
                && SCREENSHOT_UNMASK_JS.contains("S.restore()")
        );
        assert!(SCREENSHOT_VERIFY_JS.contains("S.verify()"));
        assert!(!js.contains("S.verify()") && !js.contains("UNMASKED:"));
        assert!(screenshot_mask_js(&[]).contains("const IDXS = [],"));

        assert!(check_verify_result("VERIFIED").is_ok());
        for bad in ["TAMPERED", "NO_MASK", "", "verified"] {
            assert!(
                matches!(
                    check_verify_result(bad),
                    Err(BrowserError::SecurityViolation(_))
                ),
                "{bad}"
            );
        }

        assert_eq!(check_mask_result("MASKED:0").unwrap(), 0);
        assert_eq!(check_mask_result("MASKED:3").unwrap(), 3);
        for bad in [
            "MASK_FAILED",
            "GUARD_UNAVAILABLE",
            "",
            "MASKED:",
            "MASKED:x",
            "UNMASKED:1",
        ] {
            assert!(
                matches!(
                    check_mask_result(bad),
                    Err(BrowserError::SecurityViolation(_))
                ),
                "{bad}"
            );
        }
        // The guard exposes what was filled, for masking.
        assert!(GUARD_BOOTSTRAP_JS.contains("add(filledEls, el)"));
        assert!(GUARD_BOOTSTRAP_JS.contains("holdsSecret: (x) =>"));
        assert!(GUARD_BOOTSTRAP_JS.contains("textHoldsSecret: (t) =>"));
        assert!(GUARD_BOOTSTRAP_JS.contains("add(shadowRoots, root);"));
        assert!(GUARD_BOOTSTRAP_JS.contains("add(shadowRoots, r);"));
    }

    #[test]
    fn click_at_check_js_guards_submitters_under_the_point() {
        let js = click_at_check_js(12.5, 300.0);
        assert!(!js.contains(GUARD_BOOTSTRAP_JS));
        assert!(js.contains("let X = 12.5, Y = 300, doc = document, g = G"));
        assert!(js.contains("doc.elementFromPoint(X, Y)"));
        // Same-origin frames are descended and checked with their own guard.
        assert!(js.contains("el.contentDocument") && js.contains("g.check(g.owner(b), b)"));
        assert!(
            FRAMES_GUARD_VIOLATION_JS.contains("w.frames")
                && FRAMES_GUARD_VIOLATION_JS.contains("g.take()")
        );
        assert!(js.contains("label.control"));
        assert!(js.contains("return \"SECRET_TARGET_MISMATCH\";"));
        assert!(js.contains("if (G.take()) return \"BLOCKED_BEFORE\";"));
        // Never clicks or submits from JS itself: the click is a real CDP mouse event.
        assert!(!js.contains(".click()") && !js.contains("requestSubmit"));
    }

    #[test]
    fn guard_js_shape() {
        // Looked up by a plain string key, not page-overridable `Symbol.for`.
        assert!(GUARD_BOOTSTRAP_JS.contains(&format!("const K = {GUARD_KEY:?}")));
        assert!(GUARD_VIOLATION_JS.contains(&format!("window[{GUARD_KEY:?}]")));
        assert!(!GUARD_BOOTSTRAP_JS.contains("Symbol.for"));
        // The in-page non-text type list matches the snapshot-side one.
        for t in NON_TEXT_INPUT_TYPES {
            assert!(GUARD_BOOTSTRAP_JS.contains(&format!("{t:?}")), "{t}");
        }
        // Wrappers must not be named function expressions (they'd call themselves).
        assert!(!GUARD_BOOTSTRAP_JS.contains("function attachShadow"));
        assert!(!GUARD_BOOTSTRAP_JS.contains("function submit"));
    }
}
