//! Shared helpers for the CDP mock servers: an emulation of the in-page guards that
//! `browserd::cdp_page` embeds in fill / click / submit JS, evaluated against the
//! mock's live URL + HTML. (The real JS runs in the CI `secret-guards-e2e` job,
//! against headed Chromium and Lightpanda.)
#![allow(dead_code)]

use std::collections::HashMap;

use scraper::{ElementRef, Html, Selector};
use serde_json::Value;
use url::Url;

use browserd::cdp_page::INTERACTIVE_SELECTOR as INTERACTIVE;

fn interactive(doc: &Html) -> Vec<ElementRef<'_>> {
    let sel = Selector::parse(INTERACTIVE).unwrap();
    doc.select(&sel).collect()
}

fn ref_index(expr: &str) -> Option<usize> {
    expr.split("const el = els[")
        .nth(1)?
        .split(']')
        .next()?
        .parse()
        .ok()
}

fn owner<'a>(doc: &'a Html, el: ElementRef<'a>) -> Option<ElementRef<'a>> {
    if let Some(id) = el.value().attr("form") {
        let forms = Selector::parse("form").unwrap();
        return doc.select(&forms).find(|f| f.value().id() == Some(id));
    }
    el.ancestors()
        .filter_map(ElementRef::wrap)
        .find(|a| a.value().name() == "form")
}

fn origin_of(base: &Url, raw: Option<&str>) -> String {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty());
    let url = match raw {
        Some(r) => base.join(r).ok(),
        None => Some(base.clone()),
    };
    url.map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| "null".to_string())
}

fn target(base: &Url, form: ElementRef<'_>, submitter: Option<ElementRef<'_>>) -> String {
    // A present `formaction` wins even when empty (empty = the document URL).
    let raw = match submitter.and_then(|s| s.value().attr("formaction")) {
        Some(fa) => Some(fa),
        None => form.value().attr("action"),
    };
    origin_of(base, raw)
}

fn live_type(el: ElementRef<'_>) -> String {
    let tag = el.value().name();
    if tag == "input" {
        el.value()
            .attr("type")
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "text".to_string())
    } else {
        tag.to_string()
    }
}

/// Emulate a fill expression's guard. Returns the guard's failure code, or `None`
/// when the value may be set; a successful guarded fill is recorded in `marks`
/// (element index → approved target origin).
pub fn emulate_fill(
    expr: &str,
    current_url: &str,
    html: &str,
    marks: &mut HashMap<usize, String>,
) -> Option<&'static str> {
    let g: Value = expr
        .split("const g = ")
        .nth(1)
        .and_then(|s| s.split(";\n").next())
        .and_then(|s| serde_json::from_str(s.trim()).ok())?;
    if g.is_null() {
        return None;
    }
    let idx = ref_index(expr)?;
    let live = Url::parse(current_url).ok()?;
    if live.origin().ascii_serialization() != g["page"] {
        return Some("ORIGIN_MISMATCH");
    }
    let doc = Html::parse_document(html);
    let els = interactive(&doc);
    let el = *els.get(idx)?;
    if live_type(el) != g["type"] {
        return Some("TYPE_MISMATCH");
    }
    if let Some(form) = owner(&doc, el) {
        if target(&live, form, None) != g["form"] {
            return Some("ORIGIN_MISMATCH");
        }
        let with_fa = Selector::parse("[formaction]").unwrap();
        for s in doc.select(&with_fa) {
            if owner(&doc, s).map(|o| o.id()) == Some(form.id())
                && target(&live, form, Some(s)) != g["form"]
            {
                return Some("FORMACTION_MISMATCH");
            }
        }
    }
    marks.insert(idx, g["form"].as_str().unwrap_or_default().to_string());
    None
}

/// Emulate the submission guard of a click / submit expression.
pub fn emulate_action(
    expr: &str,
    current_url: &str,
    html: &str,
    marks: &HashMap<usize, String>,
) -> Option<&'static str> {
    if marks.is_empty() {
        return None;
    }
    let live = Url::parse(current_url).ok()?;
    let doc = Html::parse_document(html);
    let els = interactive(&doc);
    let (form, submitter) = if expr.contains("el.click()") {
        let el = *els.get(ref_index(expr)?)?;
        let t = el
            .value()
            .attr("type")
            .map(|t| t.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let is_submitter = match el.value().name() {
            "button" => t != "button" && t != "reset",
            "input" => t == "submit" || t == "image",
            _ => false,
        };
        if !is_submitter {
            return None;
        }
        (owner(&doc, el)?, Some(el))
    } else if expr.contains("requestSubmit") {
        let form = match ref_index(expr) {
            Some(i) => owner(&doc, *els.get(i)?)?,
            None => doc.select(&Selector::parse("form").unwrap()).next()?,
        };
        (form, None)
    } else {
        return None;
    };
    let to = target(&live, form, submitter);
    for (&i, approved) in marks {
        let Some(&m) = els.get(i) else { continue };
        if owner(&doc, m).map(|o| o.id()) == Some(form.id()) && *approved != to {
            return Some("SECRET_TARGET_MISMATCH");
        }
    }
    None
}

/// `tag:text` of the element a click expression targets (`els[idx]` of the page's
/// interactive selector), to check that refs point at the intended element.
pub fn clicked_element(expr: &str, html: &str) -> Option<String> {
    if !expr.contains("el.click()") {
        return None;
    }
    let doc = Html::parse_document(html);
    let el = *interactive(&doc).get(ref_index(expr)?)?;
    let text = el.text().collect::<Vec<_>>().join(" ");
    Some(format!(
        "{}:{}",
        el.value().name(),
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    ))
}
