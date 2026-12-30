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

    let mut ctx = WalkContext {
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
            });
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
            });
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
}
