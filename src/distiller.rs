use std::collections::{HashMap, HashSet};

use scraper::node::Node;
use scraper::{ElementRef, Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::secrets::canonical_origin;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ElementKind {
    Link,
    Input,
    Textarea,
    Select,
    Button,
    /// `role="combobox"` or `<mat-select>`: click it to open its options.
    Combobox,
    /// `role="listbox"`: a list of options.
    Listbox,
    /// `role="option"` or `<mat-option>`: click it to pick it.
    Option,
    /// Any other element with `aria-haspopup` (a menu / dialog trigger).
    Popup,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractiveElement {
    pub ref_id: String,
    pub kind: ElementKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub form_index: Option<usize>,
    /// Current value for NON-sensitive fields only.
    /// SECURITY: Always `None` for `type=password` or any element filled via `fill_secret`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default)]
    pub secret_filled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub options: Vec<String>,
    /// ARIA state of a widget: `expanded` (an open combobox / popup trigger),
    /// `selected` (an option), `disabled`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub state: Option<String>,
}

impl InteractiveElement {
    pub fn is_fillable(&self) -> bool {
        matches!(
            self.kind,
            ElementKind::Input | ElementKind::Textarea | ElementKind::Select
        )
    }

    pub fn is_password(&self) -> bool {
        self.kind == ElementKind::Input
            && self
                .input_type
                .as_deref()
                .map(|t| t.eq_ignore_ascii_case("password"))
                .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormInfo {
    pub form_index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub method: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub hidden_fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeInfo {
    pub kind: String,
    pub indicator: String,
}

/// Compact semantic DOM snapshot returned to AI agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomSnapshot {
    pub url: String,
    pub origin: String,
    pub title: String,
    pub elements: Vec<InteractiveElement>,
    pub forms: Vec<FormInfo>,
    pub tree: String,
    pub text: String,
    /// Present when a human-verification / CAPTCHA gate is detected on the page.
    /// Pure detection only — agents must pause and request human cookie handoff.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_detected: Option<ChallengeInfo>,
}

/// Internal distillation output containing the public snapshot plus default HTML values
/// (kept out of `DomSnapshot` for sensitive fields).
pub struct DistillOutput {
    pub snapshot: DomSnapshot,
    pub html_default_values: HashMap<String, String>,
}

pub fn distill_html(
    url: &Url,
    html: &str,
    field_values: &HashMap<String, String>,
    secret_filled_refs: &HashSet<String>,
) -> DistillOutput {
    let doc = Html::parse_document(html);
    let origin = canonical_origin(url).unwrap_or_else(|_| url.origin().ascii_serialization());

    let title = Selector::parse("title")
        .ok()
        .and_then(|sel| doc.select(&sel).next())
        .map(|el| collapse_ws(&el.text().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();

    // Collect <label for="id"> text mappings
    let mut labels_by_for: HashMap<String, String> = HashMap::new();
    if let Ok(label_sel) = Selector::parse("label[for]") {
        for label_el in doc.select(&label_sel) {
            if let Some(for_id) = label_el.value().attr("for") {
                let txt = collapse_ws(&label_el.text().collect::<Vec<_>>().join(" "));
                if !txt.is_empty() {
                    labels_by_for.insert(for_id.to_string(), txt);
                }
            }
        }
    }

    let mut elements_by_id: HashMap<&str, ElementRef<'_>> = HashMap::new();
    for e in doc.tree.nodes().filter_map(ElementRef::wrap) {
        if let Some(id) = e.value().id() {
            elements_by_id.entry(id).or_insert(e);
        }
    }

    let mut ctx = WalkContext {
        elements_by_id,
        elements: Vec::new(),
        forms: Vec::new(),
        html_default_values: HashMap::new(),
        labels_by_for,
        field_values,
        secret_filled_refs,
        next_ref: 1,
        text_chunks: Vec::new(),
    };

    let root = doc.root_element();
    walk_node(root, None, false, &mut ctx);

    let tree = format_action_tree(&ctx.elements);
    let text = collapse_lines(&ctx.text_chunks);
    let challenge_detected = detect_challenge(html, &title, &text);

    let snapshot = DomSnapshot {
        url: url.to_string(),
        origin,
        title,
        elements: ctx.elements,
        forms: ctx.forms,
        tree,
        text,
        challenge_detected,
    };

    DistillOutput {
        snapshot,
        html_default_values: ctx.html_default_values,
    }
}

struct WalkContext<'a> {
    /// First element with each `id` (like `getElementById`), for `aria-labelledby`.
    elements_by_id: HashMap<&'a str, ElementRef<'a>>,
    elements: Vec<InteractiveElement>,
    forms: Vec<FormInfo>,
    html_default_values: HashMap<String, String>,
    labels_by_for: HashMap<String, String>,
    field_values: &'a HashMap<String, String>,
    secret_filled_refs: &'a HashSet<String>,
    next_ref: usize,
    text_chunks: Vec<String>,
}

impl<'a> WalkContext<'a> {
    fn alloc_ref(&mut self) -> String {
        let id = format!("@{}", self.next_ref);
        self.next_ref += 1;
        id
    }
}

fn is_skipped_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script" | "style" | "noscript" | "svg" | "template" | "iframe" | "head"
    )
}

fn is_boilerplate_text_tag(tag: &str) -> bool {
    matches!(tag, "nav" | "footer")
}

fn walk_node(
    el: ElementRef<'_>,
    current_form: Option<usize>,
    in_boilerplate: bool,
    ctx: &mut WalkContext<'_>,
) {
    let tag = el.value().name().to_ascii_lowercase();
    if is_skipped_tag(&tag) {
        return;
    }

    let boilerplate = in_boilerplate || is_boilerplate_text_tag(&tag);
    let mut active_form = current_form;
    if tag == "form" {
        active_form = Some(ctx.forms.len());
    }

    // ARIA / Angular Material widgets (anything but the native controls, which get their
    // own kinds below). Their subtree is still walked, like the page's selector does.
    let native = match tag.as_str() {
        "a" => el.value().attr("href").is_some(),
        "input" | "textarea" | "select" | "button" => true,
        _ => false,
    };
    if !native {
        if let Some(kind) = widget_kind(&el) {
            push_widget(&el, kind, active_form, ctx);
        }
    }

    match tag.as_str() {
        "form" => {
            let idx = ctx.forms.len();
            let action = el.value().attr("action").map(|s| s.trim().to_string());
            let method = el
                .value()
                .attr("method")
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "GET".to_string());
            ctx.forms.push(FormInfo {
                form_index: idx,
                action,
                method,
                hidden_fields: Vec::new(),
            });
            active_form = Some(idx);
        }
        "a" => {
            if let Some(href) = el.value().attr("href") {
                let ref_id = ctx.alloc_ref();
                let label = extract_element_label(&el, &ctx.labels_by_for);
                ctx.elements.push(InteractiveElement {
                    ref_id,
                    kind: ElementKind::Link,
                    input_type: None,
                    name: el.value().attr("name").map(str::to_string),
                    label,
                    placeholder: None,
                    href: Some(href.trim().to_string()),
                    form_index: active_form,
                    value: None,
                    secret_filled: false,
                    options: Vec::new(),
                    state: None,
                });
            }
        }
        "input" => {
            let input_type = el
                .value()
                .attr("type")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "text".to_string());

            let name = el.value().attr("name").map(str::to_string);
            let html_val = el.value().attr("value").map(str::to_string);

            if input_type == "hidden" {
                if let (Some(form_idx), Some(n)) = (active_form, name) {
                    ctx.forms[form_idx]
                        .hidden_fields
                        .push((n, html_val.unwrap_or_default()));
                }
                // Still matched by the selector's widget part (e.g. `role="combobox"`).
                if let Some(kind) = widget_kind(&el) {
                    push_widget(&el, kind, active_form, ctx);
                }
                return;
            }

            let ref_id = ctx.alloc_ref();
            if let Some(v) = &html_val {
                ctx.html_default_values.insert(ref_id.clone(), v.clone());
            }

            if matches!(input_type.as_str(), "submit" | "button" | "reset") {
                let label = html_val
                    .clone()
                    .or_else(|| extract_element_label(&el, &ctx.labels_by_for))
                    .or_else(|| Some(input_type.clone()));
                ctx.elements.push(InteractiveElement {
                    ref_id,
                    kind: ElementKind::Button,
                    input_type: Some(input_type),
                    name,
                    label,
                    placeholder: None,
                    href: None,
                    form_index: active_form,
                    value: None,
                    secret_filled: false,
                    options: Vec::new(),
                    state: None,
                });
                return;
            }

            let is_password = input_type == "password";
            let secret_filled = ctx.secret_filled_refs.contains(&ref_id);

            // SECURITY: NEVER expose value for password inputs or secret-filled inputs.
            let exposed_value = if is_password || secret_filled {
                None
            } else {
                ctx.field_values
                    .get(&ref_id)
                    .cloned()
                    .or(html_val)
                    .filter(|v| !v.is_empty())
            };

            let label = extract_element_label(&el, &ctx.labels_by_for);
            let placeholder = el.value().attr("placeholder").map(str::to_string);

            ctx.elements.push(InteractiveElement {
                ref_id,
                kind: ElementKind::Input,
                input_type: Some(input_type),
                name,
                label,
                placeholder,
                href: None,
                form_index: active_form,
                value: exposed_value,
                secret_filled,
                options: Vec::new(),
                state: None,
            });
            return;
        }
        "textarea" => {
            let ref_id = ctx.alloc_ref();
            let html_val = collapse_ws(&el.text().collect::<Vec<_>>().join(" "));
            if !html_val.is_empty() {
                ctx.html_default_values
                    .insert(ref_id.clone(), html_val.clone());
            }
            let secret_filled = ctx.secret_filled_refs.contains(&ref_id);
            let exposed_value = if secret_filled {
                None
            } else {
                ctx.field_values
                    .get(&ref_id)
                    .cloned()
                    .or(if html_val.is_empty() {
                        None
                    } else {
                        Some(html_val)
                    })
            };

            ctx.elements.push(InteractiveElement {
                ref_id,
                kind: ElementKind::Textarea,
                input_type: None,
                name: el.value().attr("name").map(str::to_string),
                label: extract_element_label(&el, &ctx.labels_by_for),
                placeholder: el.value().attr("placeholder").map(str::to_string),
                href: None,
                form_index: active_form,
                value: exposed_value,
                secret_filled,
                options: Vec::new(),
                state: None,
            });
            return;
        }
        "select" => {
            let ref_id = ctx.alloc_ref();
            let mut options = Vec::new();
            let mut selected_val = None;
            if let Ok(opt_sel) = Selector::parse("option") {
                for opt in el.select(&opt_sel) {
                    let text = collapse_ws(&opt.text().collect::<Vec<_>>().join(" "));
                    let val = opt
                        .value()
                        .attr("value")
                        .map(str::to_string)
                        .unwrap_or_else(|| text.clone());
                    if opt.value().attr("selected").is_some() || selected_val.is_none() {
                        selected_val = Some(val.clone());
                    }
                    options.push(val);
                }
            }
            if let Some(ref v) = selected_val {
                ctx.html_default_values.insert(ref_id.clone(), v.clone());
            }
            let secret_filled = ctx.secret_filled_refs.contains(&ref_id);
            let exposed_value = if secret_filled {
                None
            } else {
                ctx.field_values.get(&ref_id).cloned().or(selected_val)
            };

            ctx.elements.push(InteractiveElement {
                ref_id,
                kind: ElementKind::Select,
                input_type: None,
                name: el.value().attr("name").map(str::to_string),
                label: extract_element_label(&el, &ctx.labels_by_for),
                placeholder: None,
                href: None,
                form_index: active_form,
                value: exposed_value,
                secret_filled,
                options,
                state: None,
            });
            push_nested_interactive(&el, active_form, ctx);
            return;
        }
        "button" => {
            let ref_id = ctx.alloc_ref();
            let btn_type = el
                .value()
                .attr("type")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if active_form.is_some() {
                        "submit".to_string()
                    } else {
                        "button".to_string()
                    }
                });
            if let Some(v) = el.value().attr("value") {
                ctx.html_default_values
                    .insert(ref_id.clone(), v.to_string());
            }
            ctx.elements.push(InteractiveElement {
                ref_id,
                kind: ElementKind::Button,
                input_type: Some(btn_type),
                name: el.value().attr("name").map(str::to_string),
                label: extract_element_label(&el, &ctx.labels_by_for),
                placeholder: None,
                href: None,
                form_index: active_form,
                value: None,
                secret_filled: false,
                options: Vec::new(),
                state: None,
            });
            push_nested_interactive(&el, active_form, ctx);
            return;
        }
        _ => {}
    }

    for child in el.children() {
        match child.value() {
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    walk_node(child_el, active_form, boilerplate, ctx);
                }
            }
            Node::Text(t) if !boilerplate => {
                let s = collapse_ws(t.text.as_ref());
                if !s.is_empty() {
                    ctx.text_chunks.push(s);
                }
            }
            _ => {}
        }
    }
}

/// Kind of an element matched only by the widget part of
/// `cdp_page::INTERACTIVE_SELECTOR` (`[role="combobox"]`, `[role="listbox"]`,
/// `[role="option"]`, `[aria-haspopup]:not([aria-haspopup="false"])`, `mat-select`,
/// `mat-option`). Must agree with the selector exactly (attribute values are
/// case-sensitive there), or refs would point at the wrong element.
fn widget_kind(el: &ElementRef<'_>) -> Option<ElementKind> {
    let v = el.value();
    match v.name() {
        "mat-select" => return Some(ElementKind::Combobox),
        "mat-option" => return Some(ElementKind::Option),
        _ => {}
    }
    match v.attr("role") {
        Some("combobox") => Some(ElementKind::Combobox),
        Some("listbox") => Some(ElementKind::Listbox),
        Some("option") => Some(ElementKind::Option),
        _ => v
            .attr("aria-haspopup")
            .filter(|h| *h != "false")
            .map(|_| ElementKind::Popup),
    }
}

/// Whether `el` matches `cdp_page::INTERACTIVE_SELECTOR`.
fn matches_interactive(el: &ElementRef<'_>) -> bool {
    let v = el.value();
    match v.name() {
        "a" if v.attr("href").is_some() => true,
        "input"
            if !v
                .attr("type")
                .is_some_and(|t| t.eq_ignore_ascii_case("hidden")) =>
        {
            true
        }
        "textarea" | "select" | "button" => true,
        _ => widget_kind(el).is_some(),
    }
}

/// Give refs to the selector matches inside an element whose subtree the walk doesn't
/// enter (`<button>`, `<select>`), in document order, so refs stay aligned with the
/// page's `querySelectorAll(INTERACTIVE_SELECTOR)`.
fn push_nested_interactive(el: &ElementRef<'_>, form: Option<usize>, ctx: &mut WalkContext<'_>) {
    for d in el.descendants().skip(1).filter_map(ElementRef::wrap) {
        // Like the walk (and the page's `closest("svg")` filter): nothing in a skipped
        // subtree (e.g. `<svg>`) gets a ref.
        let skipped = std::iter::once(d)
            .chain(d.ancestors().filter_map(ElementRef::wrap))
            .take_while(|a| a.id() != el.id())
            .any(|a| is_skipped_tag(&a.value().name().to_ascii_lowercase()));
        if skipped || !matches_interactive(&d) {
            continue;
        }
        let kind = widget_kind(&d).unwrap_or(match d.value().name() {
            "a" => ElementKind::Link,
            "input" => ElementKind::Input,
            "textarea" => ElementKind::Textarea,
            "select" => ElementKind::Select,
            _ => ElementKind::Button,
        });
        push_widget(&d, kind, form, ctx);
    }
}

/// Add a widget (or a nested element, see [`push_nested_interactive`]). Never exposes a
/// value for anything that can hold typed text: only a combobox / listbox shows its
/// rendered text (the current selection), and never for an `<input>`.
fn push_widget(
    el: &ElementRef<'_>,
    kind: ElementKind,
    form: Option<usize>,
    ctx: &mut WalkContext<'_>,
) {
    let ref_id = ctx.alloc_ref();
    let secret_filled = ctx.secret_filled_refs.contains(&ref_id);
    let v = el.value();
    let text = collapse_ws(&el.text().collect::<Vec<_>>().join(" "));
    let label = widget_label(el, ctx);
    let value = match kind {
        _ if secret_filled => None,
        ElementKind::Combobox | ElementKind::Listbox if v.name() != "input" => {
            Some(text).filter(|t| !t.is_empty() && Some(t) != label.as_ref())
        }
        _ => None,
    };
    let is = |attr: &str| v.attr(attr) == Some("true");
    let state = if is("aria-disabled") || v.attr("disabled").is_some() {
        Some("disabled")
    } else if is("aria-expanded") {
        Some("expanded")
    } else if is("aria-selected") {
        Some("selected")
    } else {
        None
    };
    let input_type = match kind {
        ElementKind::Input => Some(
            v.attr("type")
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "text".to_string()),
        ),
        _ => None,
    };
    ctx.elements.push(InteractiveElement {
        ref_id,
        kind,
        input_type,
        name: v
            .attr("name")
            .or_else(|| v.attr("formcontrolname"))
            .map(str::to_string),
        label,
        placeholder: v.attr("placeholder").map(str::to_string),
        href: v.attr("href").map(|h| h.trim().to_string()),
        form_index: form,
        value,
        secret_filled,
        options: Vec::new(),
        state: state.map(str::to_string),
    });
}

/// Label of a widget: `aria-label`, else the text of its `aria-labelledby` elements,
/// else the usual label sources.
fn widget_label(el: &ElementRef<'_>, ctx: &WalkContext<'_>) -> Option<String> {
    if let Some(aria) = el.value().attr("aria-label") {
        let s = collapse_ws(aria);
        if !s.is_empty() {
            return Some(s);
        }
    }
    if let Some(ids) = el.value().attr("aria-labelledby") {
        let mut parts = Vec::new();
        for id in ids.split_whitespace().take(8) {
            if let Some(t) = ctx.elements_by_id.get(id) {
                let s = collapse_ws(&t.text().collect::<Vec<_>>().join(" "));
                if !s.is_empty() {
                    parts.push(s);
                }
            }
        }
        if !parts.is_empty() {
            return Some(parts.join(" "));
        }
    }
    extract_element_label(el, &ctx.labels_by_for)
}

fn extract_element_label(
    el: &ElementRef<'_>,
    labels_by_for: &HashMap<String, String>,
) -> Option<String> {
    if let Some(aria) = el.value().attr("aria-label") {
        let s = collapse_ws(aria);
        if !s.is_empty() {
            return Some(s);
        }
    }
    if let Some(id) = el.value().attr("id") {
        if let Some(lbl) = labels_by_for.get(id) {
            return Some(lbl.clone());
        }
    }
    let inner = collapse_ws(&el.text().collect::<Vec<_>>().join(" "));
    if !inner.is_empty() {
        return Some(inner);
    }
    None
}

fn format_action_tree(elements: &[InteractiveElement]) -> String {
    let mut lines = Vec::with_capacity(elements.len());
    for el in elements {
        let mut parts = Vec::new();
        let tag_desc = match el.kind {
            ElementKind::Link => "[link]".to_string(),
            ElementKind::Input => {
                let t = el.input_type.as_deref().unwrap_or("text");
                let mut attrs = vec![format!("input:{t}")];
                if let Some(ref name) = el.name {
                    attrs.push(format!("name={name}"));
                }
                if let Some(ref ph) = el.placeholder {
                    attrs.push(format!("placeholder=\"{ph}\""));
                }
                format!("[{}]", attrs.join(" "))
            }
            ElementKind::Textarea => {
                let mut attrs = vec!["textarea".to_string()];
                if let Some(ref name) = el.name {
                    attrs.push(format!("name={name}"));
                }
                format!("[{}]", attrs.join(" "))
            }
            ElementKind::Select => {
                let mut attrs = vec!["select".to_string()];
                if let Some(ref name) = el.name {
                    attrs.push(format!("name={name}"));
                }
                format!("[{}]", attrs.join(" "))
            }
            ElementKind::Button => {
                let t = el.input_type.as_deref().unwrap_or("button");
                format!("[button:{t}]")
            }
            ElementKind::Combobox => "[combobox]".to_string(),
            ElementKind::Listbox => "[listbox]".to_string(),
            ElementKind::Option => "[option]".to_string(),
            ElementKind::Popup => "[popup]".to_string(),
        };
        let tag_desc = match (&el.state, tag_desc.strip_suffix(']')) {
            (Some(state), Some(open)) => format!("{open} {state}]"),
            _ => tag_desc,
        };

        parts.push(el.ref_id.clone());
        parts.push(tag_desc);

        if let Some(ref label) = el.label {
            parts.push(label.clone());
        }
        if let Some(ref href) = el.href {
            parts.push(format!("-> {href}"));
        }
        if el.secret_filled {
            parts.push("(filled:[REDACTED])".to_string());
        } else if let Some(ref val) = el.value {
            if !el.is_password() {
                parts.push(format!("value=\"{val}\""));
            }
        }

        lines.push(parts.join(" "));
    }
    lines.join("\n")
}

/// Detect common human-verification / CAPTCHA gates cleanly.
/// Pure detection and reporting only — never attempts to solve, click, or bypass.
pub fn detect_challenge(html: &str, title: &str, text: &str) -> Option<ChallengeInfo> {
    let html_l = html.to_ascii_lowercase();
    let title_l = title.trim().to_ascii_lowercase();
    let text_l = text.to_ascii_lowercase();

    if html_l.contains("cf-turnstile") || html_l.contains("challenges.cloudflare.com/turnstile") {
        return Some(ChallengeInfo {
            kind: "cloudflare_turnstile".to_string(),
            indicator: "cf-turnstile".to_string(),
        });
    }
    if html_l.contains("cdn-cgi/challenge-platform") || html_l.contains("_cf_chl_opt") {
        return Some(ChallengeInfo {
            kind: "cloudflare_challenge".to_string(),
            indicator: "cdn-cgi/challenge-platform".to_string(),
        });
    }
    if title_l == "just a moment..."
        || title_l.contains("attention required! | cloudflare")
        || text_l.contains("performing security verification")
    {
        return Some(ChallengeInfo {
            kind: "cloudflare_challenge".to_string(),
            indicator: format!("title:{}", title.trim()),
        });
    }
    if html_l.contains("g-recaptcha")
        || html_l.contains("google.com/recaptcha/api.js")
        || html_l.contains("recaptcha.net/recaptcha")
    {
        return Some(ChallengeInfo {
            kind: "recaptcha".to_string(),
            indicator: "g-recaptcha".to_string(),
        });
    }
    if html_l.contains("h-captcha") || html_l.contains("js.hcaptcha.com/1/api.js") {
        return Some(ChallengeInfo {
            kind: "hcaptcha".to_string(),
            indicator: "h-captcha".to_string(),
        });
    }
    if html_l.contains("altcha-widget") {
        return Some(ChallengeInfo {
            kind: "altcha".to_string(),
            indicator: "altcha-widget".to_string(),
        });
    }
    if text_l.contains("verify you are human")
        || text_l.contains("confirm you are human")
        || text_l.contains("checking your browser")
    {
        return Some(ChallengeInfo {
            kind: "human_verification".to_string(),
            indicator: "text:verify you are human".to_string(),
        });
    }

    None
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collapse_lines(chunks: &[String]) -> String {
    chunks
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distiller_never_leaks_password_or_secret_values() {
        let html = r#"
        <html>
          <head><title>Sign In</title><script>var x = 1;</script><style>body{}</style></head>
          <body>
            <nav>Boilerplate Nav</nav>
            <h1>Login</h1>
            <form action="/login" method="POST">
              <input type="hidden" name="csrf" value="tok123" />
              <label for="email">Email</label>
              <input id="email" type="email" name="email" value="alice@example.com" />
              <label for="pw">Password</label>
              <input id="pw" type="password" name="password" value="prepopulated-secret" />
              <input type="text" name="totp" />
              <button type="submit">Sign in</button>
            </form>
          </body>
        </html>
        "#;

        let url = Url::parse("https://example.com/login").unwrap();
        let mut field_values = HashMap::new();
        field_values.insert("@2".to_string(), "super-secret-pw".to_string());
        field_values.insert("@3".to_string(), "123456".to_string());
        let mut secret_refs = HashSet::new();
        secret_refs.insert("@2".to_string());
        secret_refs.insert("@3".to_string());

        let out = distill_html(&url, html, &field_values, &secret_refs);
        assert_eq!(out.snapshot.title, "Sign In");
        assert!(!out.snapshot.text.contains("var x = 1"));
        assert!(!out.snapshot.text.contains("Boilerplate Nav"));
        assert!(out.snapshot.text.contains("Login"));

        // Password and secret-filled inputs MUST NOT expose their values
        assert!(!out.snapshot.tree.contains("prepopulated-secret"));
        assert!(!out.snapshot.tree.contains("super-secret-pw"));
        assert!(!out.snapshot.tree.contains("123456"));

        let pw_el = out
            .snapshot
            .elements
            .iter()
            .find(|e| e.ref_id == "@2")
            .unwrap();
        assert_eq!(pw_el.value, None);
        assert!(pw_el.secret_filled);

        let totp_el = out
            .snapshot
            .elements
            .iter()
            .find(|e| e.ref_id == "@3")
            .unwrap();
        assert_eq!(totp_el.value, None);
        assert!(totp_el.secret_filled);

        // Hidden CSRF field is preserved in FormInfo
        assert_eq!(out.snapshot.forms.len(), 1);
        assert_eq!(
            out.snapshot.forms[0].hidden_fields,
            vec![("csrf".to_string(), "tok123".to_string())]
        );
    }

    /// Angular Material markup as on the GCP console's "Create OAuth client ID" page.
    const MAT_SELECT_PAGE: &str = r#"
        <html><head><title>Create OAuth client ID</title></head><body>
        <form>
          <mat-form-field>
            <label id="mat-mdc-form-field-label-0">Application type</label>
            <mat-select role="combobox" aria-haspopup="listbox" aria-expanded="true"
                formcontrolname="type" aria-labelledby="mat-mdc-form-field-label-0">
              <div class="mat-mdc-select-value"><span>Web application</span></div>
            </mat-select>
          </mat-form-field>
          <input type="hidden" role="combobox" name="h">
          <input role="combobox" aria-autocomplete="list" name="search">
          <button type="button" aria-haspopup="menu">More</button>
          <select name="native"><option role="option">x</option></select>
          <button type="submit"><a href="/nested">nested link</a></button>
        </form>
        <div class="cdk-overlay-container">
          <div role="listbox" aria-label="Application type">
            <mat-option role="option" aria-selected="true">Web application</mat-option>
            <mat-option role="option">Android</mat-option>
            <div role="option" aria-disabled="true">iOS</div>
          </div>
        </div>
        <div aria-haspopup="false">not a trigger</div>
        <div role="COMBOBOX">case differs: not matched by the page's selector</div>
        <a role="option">option without href</a>
        </body></html>"#;

    #[test]
    fn mat_select_and_aria_widgets_are_interactive_refs() {
        let url = Url::parse("https://console.cloud.google.com/auth/clients/create").unwrap();
        let out = distill_html(&url, MAT_SELECT_PAGE, &HashMap::new(), &HashSet::new());
        let els = &out.snapshot.elements;
        let by_ref = |r: &str| els.iter().find(|e| e.ref_id == r).unwrap();

        let sel = by_ref("@1");
        assert_eq!(sel.kind, ElementKind::Combobox);
        assert_eq!(sel.label.as_deref(), Some("Application type"));
        assert_eq!(sel.name.as_deref(), Some("type"));
        assert_eq!(sel.value.as_deref(), Some("Web application"));
        assert_eq!(sel.state.as_deref(), Some("expanded"));
        assert!(
            !sel.is_fillable(),
            "picked by clicking an option, not filled"
        );

        // An <input role=combobox> stays a (fillable) input with its type.
        let search = els
            .iter()
            .find(|e| e.name.as_deref() == Some("search"))
            .unwrap();
        assert_eq!(search.kind, ElementKind::Input);
        assert_eq!(search.input_type.as_deref(), Some("text"));

        let kinds: Vec<ElementKind> = els.iter().map(|e| e.kind).collect();
        use ElementKind::*;
        assert_eq!(
            kinds,
            [
                Combobox, Combobox, Input, Button, Select, Option, Button, Link, Listbox, Option,
                Option, Option, Option
            ]
        );
        let options: Vec<(&str, std::option::Option<&str>)> = els
            .iter()
            .filter(|e| e.kind == Option && e.label.is_some())
            .map(|e| (e.label.as_deref().unwrap(), e.state.as_deref()))
            .collect();
        assert!(options.contains(&("Web application", Some("selected"))));
        assert!(options.contains(&("Android", None)));
        assert!(options.contains(&("iOS", Some("disabled"))));
        let tree = &out.snapshot.tree;
        assert!(tree.contains("@1 [combobox expanded] Application type value=\"Web application\""));
        assert!(tree.contains("[option selected] Web application"));
    }

    /// A chart with a menu button and an option inside `<svg>` before the real buttons.
    const SVG_PAGE: &str = r##"<html><body>
        <svg><g role="button" aria-haspopup="true"><text>Export</text></g>
          <g role="option" aria-selected="true"></g><a href="#point">p</a>
          <foreignObject><button name="in-svg">x</button></foreignObject></svg>
        <button name="delete">Delete</button><button name="keep">Keep</button>
        </body></html>"##;

    /// SVG content gets no refs, so `@1` is the first button after the chart.
    #[test]
    fn svg_widgets_do_not_shift_refs() {
        let url = Url::parse("https://example.test/").unwrap();
        let out = distill_html(&url, SVG_PAGE, &HashMap::new(), &HashSet::new());
        let els: Vec<(&str, Option<&str>)> = out
            .snapshot
            .elements
            .iter()
            .map(|e| (e.ref_id.as_str(), e.name.as_deref()))
            .collect();
        assert_eq!(els, [("@1", Some("delete")), ("@2", Some("keep"))]);
    }

    /// Inputs nested in a `<button>` get refs; a secret fill into one is reported.
    #[test]
    fn nested_input_reports_secret_filled() {
        let url = Url::parse("https://example.test/").unwrap();
        let html = r#"<button>b<input name="code" value="v"></button>"#;
        let filled = HashSet::from(["@2".to_string()]);
        let out = distill_html(&url, html, &HashMap::new(), &filled);
        let el = &out.snapshot.elements[1];
        assert_eq!(el.name.as_deref(), Some("code"));
        assert!(el.secret_filled && el.value.is_none());
    }

    /// Refs are indexes into the page's `querySelectorAll(INTERACTIVE_SELECTOR)`: the
    /// distiller must give one ref to exactly those elements, in the same order.
    #[test]
    fn refs_align_with_the_page_selector() {
        use crate::cdp_page::INTERACTIVE_SELECTOR;
        let pages = [
            MAT_SELECT_PAGE,
            r#"<html><body><a>no href</a><a href="/x">x</a><input type="hidden" name="c">
               <form role="listbox"><input name="q"><textarea></textarea></form>
               <nav><span role="option">in nav</span></nav>
               <button><span role="option">in button</span><input name="in-btn"></button>
               <div aria-haspopup="dialog"><span aria-haspopup="true">inner</span></div>
               </body></html>"#,
            SVG_PAGE,
            r#"<html><body><button><svg role="option"><g aria-haspopup="true"></g></svg>
               <span role="option">x</span></button><select><option>a</option></select>
               </body></html>"#,
        ];
        for html in pages {
            let url = Url::parse("https://example.test/").unwrap();
            let out = distill_html(&url, html, &HashMap::new(), &HashSet::new());
            let doc = Html::parse_document(html);
            let sel = Selector::parse(INTERACTIVE_SELECTOR).unwrap();
            // The page side drops matches with `el.closest("svg")`.
            let page: Vec<String> = doc
                .select(&sel)
                .filter(|e| {
                    !std::iter::once(*e)
                        .chain(e.ancestors().filter_map(ElementRef::wrap))
                        .any(|a| a.value().name() == "svg")
                })
                .map(|e| e.value().name().to_string())
                .collect();
            let refs: Vec<String> = out
                .snapshot
                .elements
                .iter()
                .map(|e| e.ref_id.clone())
                .collect();
            let want: Vec<String> = (1..=page.len()).map(|i| format!("@{i}")).collect();
            assert_eq!(
                refs, want,
                "ref count/order differs from the selector: {page:?}"
            );
        }
    }
}
