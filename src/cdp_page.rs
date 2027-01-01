//! Page-driving helpers shared by the CDP engines (Lightpanda and Chromium), so both
//! enforce the same secret-fill guards and per-domain header scoping.

use std::sync::Arc;

use serde_json::{json, Value};
use url::Url;

use crate::cdp::CdpClient;
use crate::config::Config;
use crate::distiller::{DomSnapshot, ElementKind};
use crate::error::{BrowserError, Result};
use crate::secrets::canonical_origin;

/// Selector matching interactive elements in the exact document order assigned by `distiller.rs`.
pub const INTERACTIVE_SELECTOR: &str =
    r#"a[href], input:not([type="hidden"]), textarea, select, button"#;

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

/// In-page secret submission guard, installed on every new document via
/// `Page.addScriptToEvaluateOnNewDocument` (see [`install_guard_bootstrap`]) so it runs
/// before any page script, and lazily by the fill / click / submit JS as a fallback.
/// Idempotent. It defines a frozen API as a non-enumerable, non-writable,
/// non-configurable `window[Symbol.for("browserd.guard")]`, and keeps its state in a
/// closure. It captures the DOM natives it uses at install time, so later page
/// overrides don't affect it.
///
/// - `record(el, origin, value)`: called by a guarded fill before the value is set.
/// - A capturing `submit` listener on `window` (the first listener on the path, and
///   never removable, since page JS has no reference to it) plus every shadow root,
///   and a locked-down `HTMLFormElement.prototype.submit`. So every submission, not
///   just those browserd starts, is checked: Enter-key implicit submission,
///   `requestSubmit(btn)` / `btn.click()` from page JS, and auto-submit on the fill's
///   own input events. A blocked submission is cancelled (`preventDefault` +
///   `stopImmediatePropagation`, so page submit handlers don't see it either) and its
///   target origin queued for [`GUARD_VIOLATION_JS`].
/// - `check(form, submitter)`: the target origin a submission is refused for, or
///   `null`. The target is the submitter's `formaction` if it has the attribute, else
///   the form's `action`; an empty value means the document URL, and otherwise it's
///   resolved against `document.baseURI`. Refused when, among the fields the form
///   submits (including hidden ones and ones joined via `form="id"`):
///   1. a field browserd filled is approved for a different origin; or (page-level
///      fallback for fields re-rendered as new nodes or copied elsewhere)
///   2. a field holds a value browserd filled (or contains it, for values of 8+
///      characters) approved for a different origin; or
///   3. a field is a password input and the target isn't an approved origin of any
///      secret filled in this document.
///
///   If the engine doesn't expose `event.submitter`, every `formaction` owned by the
///   form is checked too. Errors fail closed.
///
/// Filled values are kept only in this closure, which lives as long as the document
/// (the same scope as the field holding them). Page JS on an approved origin is trusted
/// (it can read the field anyway); this guards against markup the page renders after the
/// fill, not against hostile script.
pub const GUARD_BOOTSTRAP_JS: &str = r#"(function () {
    const K = Symbol.for("browserd.guard");
    if (Object.prototype.hasOwnProperty.call(window, K)) return;
    const apply = Reflect.apply;
    const E = Element.prototype;
    const getAttr = E.getAttribute, hasAttr = E.hasAttribute, closest = E.closest;
    const qsa = Document.prototype.querySelectorAll, byId = Document.prototype.getElementById;
    const prevent = Event.prototype.preventDefault, stopNow = Event.prototype.stopImmediatePropagation;
    const FP = window.HTMLFormElement && HTMLFormElement.prototype;
    const elsDesc = FP && Object.getOwnPropertyDescriptor(FP, "elements");
    const nativeSubmit = FP && FP.submit;
    const OURL = URL, wm = new WeakMap(), wmGet = WeakMap.prototype.get, wmSet = WeakMap.prototype.set;
    const recs = [], blocked = [];
    const attr = (x, n) => apply(getAttr, x, [n]);
    const owner = (x) => x.form || (attr(x, "form") ? apply(byId, document, [attr(x, "form")]) : null) || apply(closest, x, ["form"]);
    const target = (f, s) => {
        let raw = null;
        if (s && apply(hasAttr, s, ["formaction"])) raw = attr(s, "formaction");
        else if (f && apply(hasAttr, f, ["action"])) raw = attr(f, "action");
        raw = raw === null ? "" : String(raw).trim();
        try { return new OURL(raw === "" ? location.href : raw, document.baseURI || location.href).origin; } catch (e) { return "null"; }
    };
    const fields = (f) => {
        const out = [];
        const own = elsDesc && elsDesc.get ? apply(elsDesc.get, f, []) : null;
        if (own) for (let i = 0; i < own.length; i++) out.push(own[i]);
        const xs = apply(qsa, document, ["input, textarea"]);
        for (let i = 0; i < xs.length; i++) if (owner(xs[i]) === f) out.push(xs[i]);
        return out;
    };
    const refused = (xs, to) => {
        let approved = false;
        for (let j = 0; j < recs.length; j++) if (recs[j].o === to) approved = true;
        for (let i = 0; i < xs.length; i++) {
            const x = xs[i];
            const o = apply(wmGet, wm, [x]);
            if (o !== undefined && o !== to) return true;
            const tag = String(x.tagName || "").toUpperCase();
            if (tag !== "INPUT" && tag !== "TEXTAREA") continue;
            if (tag === "INPUT" && String(attr(x, "type") || "").trim().toLowerCase() === "password" && !approved) return true;
            const v = x.value;
            if (typeof v !== "string" || v === "") continue;
            for (let j = 0; j < recs.length; j++) {
                const r = recs[j];
                if (r.o !== to && (v === r.v || (r.v.length >= 8 && v.indexOf(r.v) !== -1))) return true;
            }
        }
        return false;
    };
    const check = (f, s, anySubmitter) => {
        if (!f || recs.length === 0) return null;
        const xs = fields(f);
        const tos = [target(f, s)];
        if (anySubmitter) {
            const fa = apply(qsa, document, ["[formaction]"]);
            for (let i = 0; i < fa.length; i++) if (owner(fa[i]) === f) tos.push(target(f, fa[i]));
        }
        for (let i = 0; i < tos.length; i++) if (refused(xs, tos[i])) return tos[i];
        return null;
    };
    const isForm = (x) => !FP || apply(Object.prototype.isPrototypeOf, FP, [x]);
    const onSubmit = (e) => {
        let to;
        try {
            if (!isForm(e.target)) return;
            const hasSubmitter = "submitter" in e;
            to = check(e.target, hasSubmitter ? e.submitter : null, !hasSubmitter);
        } catch (err) { to = recs.length ? "unknown" : null; }
        if (to !== null) { apply(prevent, e, []); apply(stopNow, e, []); blocked.push(to); }
    };
    window.addEventListener("submit", onSubmit, true);
    const lock = (obj, name, value) => { try { Object.defineProperty(obj, name, { value: value, writable: false, configurable: false, enumerable: true }); } catch (e) {} };
    if (nativeSubmit) lock(FP, "submit", function submit() {
        let to;
        try { to = check(this, null, false); } catch (err) { to = recs.length ? "unknown" : null; }
        if (to !== null) { blocked.push(to); return; }
        return apply(nativeSubmit, this, arguments);
    });
    const attachShadow = E.attachShadow;
    if (attachShadow) lock(E, "attachShadow", function attachShadow() {
        const root = apply(attachShadow, this, arguments);
        root.addEventListener("submit", onSubmit, true);
        return root;
    });
    Object.defineProperty(window, K, { enumerable: false, writable: false, configurable: false, value: Object.freeze({
        owner: owner,
        target: target,
        record: (el, o, v) => { apply(wmSet, wm, [el, o]); recs.push({ o: String(o), v: String(v) }); },
        check: (f, s) => check(f, s, false),
        take: () => { const r = blocked.join(" "); blocked.length = 0; return r; },
    }) });
})();"#;

/// Statements run at the start of every guarded fill / click / submit evaluation:
/// install the guard if the init script didn't (engine without
/// `addScriptToEvaluateOnNewDocument`, or a document that predates it) and bind it to `G`.
fn guard_prelude() -> String {
    format!(
        "\n                {GUARD_BOOTSTRAP_JS}\n                const G = window[Symbol.for(\"browserd.guard\")];"
    )
}

/// Register [`GUARD_BOOTSTRAP_JS`] to run first in every new document of the page.
/// Best-effort: engines lacking the method still get the guard lazily at fill time.
pub async fn install_guard_bootstrap(client: &CdpClient, session_id: Option<&str>) {
    if let Err(e) = client
        .call_with_session(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": GUARD_BOOTSTRAP_JS }),
            session_id,
        )
        .await
    {
        tracing::warn!(error = %e, "guard bootstrap not registered; installing lazily at fill time");
    }
}

/// JS that sets element `idx`'s value in a single `Runtime.evaluate`. With a `guard`
/// (secret fills), the live document's origin, the element's type and its form's action
/// origin are re-verified in that same evaluation, so a redirect or re-render after the
/// snapshot cannot steer the secret elsewhere. That includes the `formaction` of every
/// element owned by the form (also ones outside it joined via `form="id"`). The filled
/// element, its value and approved target origin are then recorded with the in-page
/// submission guard ([`GUARD_BOOTSTRAP_JS`]) before the value is set. Interpret the
/// result with [`check_inject_result`].
pub fn inject_value_js(idx: usize, value: &str, guard: Option<&SecretFillGuard>) -> Result<String> {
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
                const els = document.querySelectorAll({selector:?});
                const el = els[{idx}];
                if (!el) return "NOT_FOUND";
                const g = {guard_json};
                if (g) {{{prelude}
                    if (!G) return "GUARD_UNAVAILABLE";
                    if (location.origin !== g.page) return "ORIGIN_MISMATCH";
                    const tag = (el.tagName || "").toUpperCase();
                    const t = tag === "INPUT"
                        ? ((el.getAttribute("type") || "").trim().toLowerCase() || "text")
                        : tag.toLowerCase();
                    if (t !== g.type) return "TYPE_MISMATCH";
                    if (tag !== "INPUT" && tag !== "TEXTAREA") return "NOT_FILLABLE";
                    if (tag === "INPUT" && {non_text:?}.includes(t)) return "NOT_FILLABLE";
                    const f = G.owner(el);
                    if (f) {{
                        if (G.target(f, null) !== g.form) return "ORIGIN_MISMATCH";
                        const fa = document.querySelectorAll("[formaction]");
                        for (let i = 0; i < fa.length; i++) {{
                            if (G.owner(fa[i]) === f && G.target(f, fa[i]) !== g.form) return "FORMACTION_MISMATCH";
                        }}
                    }}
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
        selector = INTERACTIVE_SELECTOR,
        non_text = NON_TEXT_INPUT_TYPES,
        prelude = guard_prelude(),
    ))
}

/// JS that clicks element `idx`. Clicking a submitter (submit button / `input`
/// `submit`|`image`) is refused up front if the guard would block its submission; a
/// submission the click still triggers (e.g. via page handlers) and the guard blocks is
/// reported as `SUBMIT_BLOCKED`. Interpret with [`check_action_result`].
pub fn click_js(idx: usize) -> String {
    format!(
        r#"(function() {{
                const els = document.querySelectorAll({selector:?});
                const el = els[{idx}];
                if (!el) return "NOT_FOUND";{prelude}
                if (!G) return "GUARD_UNAVAILABLE";
                const tag = (el.tagName || "").toUpperCase();
                const t = (el.getAttribute("type") || "").trim().toLowerCase();
                if ((tag === "BUTTON" && t !== "button" && t !== "reset")
                    || (tag === "INPUT" && (t === "submit" || t === "image"))) {{
                    if (G.check(G.owner(el), el) !== null) return "SECRET_TARGET_MISMATCH";
                }}
                el.click();
                return G.take() ? "SUBMIT_BLOCKED" : "OK";
            }})()"#,
        selector = INTERACTIVE_SELECTOR,
        prelude = guard_prelude(),
    )
}

/// JS that submits the form owning element `idx` (or the first form), with the same
/// guard as [`click_js`]. Interpret with [`check_action_result`].
pub fn submit_js(idx: Option<usize>) -> String {
    let find_form = match idx {
        Some(idx) => format!(
            r#"const els = document.querySelectorAll({INTERACTIVE_SELECTOR:?});
                const el = els[{idx}];
                if (!el) return "NOT_FOUND";
                const form = G.owner(el);"#
        ),
        None => "const form = document.forms[0];".to_string(),
    };
    format!(
        r#"(function() {{{prelude}
                if (!G) return "GUARD_UNAVAILABLE";
                {find_form}
                if (!form) return "NO_FORM";
                if (G.check(form, null) !== null) return "SECRET_TARGET_MISMATCH";
                if (form.requestSubmit) form.requestSubmit(); else form.submit();
                return G.take() ? "SUBMIT_BLOCKED" : "OK";
            }})()"#,
        prelude = guard_prelude(),
    )
}

/// Map the [`click_js`] / [`submit_js`] result to an error. Only `"OK"` is success.
pub fn check_action_result(ref_id: Option<&str>, res: &str) -> Result<()> {
    let ref_id = ref_id.unwrap_or("<none>").to_string();
    match res {
        "OK" => Ok(()),
        "NOT_FOUND" => Err(BrowserError::ElementNotFound(ref_id)),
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
        "GUARD_UNAVAILABLE" => Err(BrowserError::SecurityViolation(
            "the in-page secret submission guard could not be installed; action refused"
                .to_string(),
        )),
        _ => Err(BrowserError::Internal(format!(
            "unexpected result acting on {ref_id}; page state unknown"
        ))),
    }
}

/// JS returning the submissions the in-page guard blocked since the last call (and
/// clearing them): `"NONE"`, or `"BLOCKED:"` followed by the refused target origins.
pub const GUARD_VIOLATION_JS: &str = r#"(function() {
    const G = window[Symbol.for("browserd.guard")];
    const r = G ? G.take() : "";
    return r ? "BLOCKED:" + r : "NONE";
})()"#;

/// Map the [`GUARD_VIOLATION_JS`] result to an error: a blocked submission is reported
/// as a 403 on the action after it happened (it was already cancelled in the page).
/// Only a `BLOCKED:` result is a violation; anything else (e.g. `NONE`) is not.
pub fn check_guard_violation(res: &str) -> Result<()> {
    match res.strip_prefix("BLOCKED:") {
        Some(origins) => Err(BrowserError::SecurityViolation(format!(
            "the page tried to submit a form holding a filled secret to an origin it was not approved for ({}); the submission was blocked",
            origins.trim()
        ))),
        None => Ok(()),
    }
}

/// Map the [`inject_value_js`] result to an error. Any guard failure is a security
/// violation (403): the secret was not set.
pub fn check_inject_result(ref_id: &str, res: &str) -> Result<()> {
    match res {
        "NOT_FOUND" => Err(BrowserError::ElementNotFound(ref_id.to_string())),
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

/// Per-domain `headers` (beyond `[defaults]`) must only reach matching hosts, never
/// third-party subresources: intercept requests with the Fetch domain and add them
/// per request URL. Interception is scoped to the hosts that define headers, events
/// arrive on a lossless dedicated stream, and every paused request is always
/// resumed (concurrently, see [`resume_paused_request`]), so a slow or failing path
/// can't stall a page load.
///
/// Returns `None` when no domain defines headers or the engine rejects `Fetch.enable`
/// (in which case per-domain headers are simply not sent).
pub async fn start_domain_header_interceptor(
    client: &Arc<CdpClient>,
    session_id: Option<String>,
    config: &Arc<Config>,
) -> Option<tokio::task::JoinHandle<()>> {
    let patterns = fetch_patterns_for_header_domains(config);
    if patterns.is_empty() {
        return None;
    }
    let mut paused = client.subscribe_fetch_paused();
    if let Err(e) = client
        .call_with_session(
            "Fetch.enable",
            json!({ "patterns": patterns }),
            session_id.as_deref(),
        )
        .await
    {
        tracing::warn!(error = %e, "Fetch.enable failed; per-domain headers will not be sent");
        return None;
    }
    let client = Arc::clone(client);
    let config = Arc::clone(config);
    Some(tokio::spawn(async move {
        while let Some(ev) = paused.recv().await {
            let Some(request_id) = ev.params.get("requestId").cloned() else {
                continue;
            };
            let params = continue_params(&config, request_id.clone(), &ev.params);
            let client = Arc::clone(&client);
            let sid = session_id.clone();
            tokio::spawn(async move {
                resume_paused_request(&client, sid.as_deref(), request_id, params).await;
            });
        }
    }))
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
        let js = inject_value_js(0, "pw", Some(&g)).unwrap();
        assert!(js.contains(
            r#"const g = {"form":"https://site.test","page":"https://site.test","type":"password"};"#
        ));
        assert!(inject_value_js(0, "v", None)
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
        assert!(click_js(3).contains("const el = els[3];"));
        assert!(submit_js(None).contains("document.forms[0]"));
    }

    #[test]
    fn guard_is_installed_by_every_guarded_action() {
        let url = Url::parse("https://site.test/login").unwrap();
        let snap = snapshot(&url, r#"<form><input type="password"></form>"#);
        let g = SecretFillGuard::from_snapshot(&url, &snap, "@1").unwrap();
        let fill = inject_value_js(0, "pw", Some(&g)).unwrap();
        for js in [
            fill.as_str(),
            &click_js(0),
            &submit_js(Some(0)),
            &submit_js(None),
        ] {
            assert!(js.contains(GUARD_BOOTSTRAP_JS));
        }
        assert!(fill.contains(r#"G.record(el, g.form, "pw");"#));
        // An unguarded fill neither installs nor records.
        assert!(!inject_value_js(0, "v", None).unwrap().contains("G.record"));
    }

    #[test]
    fn blocked_submissions_are_reported_as_403() {
        assert!(check_guard_violation("NONE").is_ok());
        // Only an explicit BLOCKED: result is a violation.
        assert!(check_guard_violation("").is_ok());
        assert!(check_guard_violation("OK").is_ok());
        match check_guard_violation("BLOCKED:http://evil.test") {
            Err(BrowserError::SecurityViolation(m)) => assert!(m.contains("http://evil.test")),
            other => panic!("expected a security violation, got {other:?}"),
        }
    }
}
