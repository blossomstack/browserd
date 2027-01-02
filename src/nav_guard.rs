//! Browser-level secret check for navigations (Chromium): the second layer behind the
//! in-page guard (`cdp_page::GUARD_BOOTSTRAP_JS`), outside anything page script can
//! reach.
//!
//! Once a secret is filled, every navigation request of every target in the browser
//! (the page, its frames, and popups it opens) is paused by browser-level `Fetch`
//! interception (see `cdp_page::start_request_interceptor`) and checked here before it
//! leaves. A request is aborted (`Fetch.failRequest` with `Aborted`, which cancels the
//! navigation without an error page) when:
//! - its URL or body carries a filled secret (raw, or percent / form-encoded), and its
//!   origin is not one that secret was approved for; or
//! - it has a body browserd can't read (e.g. a file upload), goes to an origin no filled
//!   secret was approved for, and some secret was filled; or
//! - it carries [`BLOCK_MARKER`]: the in-page guard emptied a submission it refused but
//!   could not cancel (already counted in the page, so not counted again here, unless
//!   it is [`BLOCK_MARKER_REPORT`] from a guard whose count browserd can't read).
//!
//! That covers submissions the in-page listeners can't see or can be raced on: forms in
//! shadow roots, forms moved into a popup's `about:blank` document that page script
//! reached before the popup's guard was installed, `form.submit()` from any realm, and
//! a form re-pointed by page script after the in-page check.
//!
//! Not covered: subresource requests (`fetch`, XHR, `sendBeacon`, images, ...),
//! WebSockets, and secrets transformed beyond percent / form encoding (e.g. base64)
//! before being put in a URL or body.
//!
//! Filled values are held (zeroized on drop) for the life of the Chromium instance: a
//! value may outlive its field, e.g. copied into storage by page script.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use base64::Engine;
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::cdp_page::{BLOCK_MARKER, BLOCK_MARKER_REPORT};
use crate::secrets::canonical_origin;

/// Shortest filled value matched as a substring of a URL or body. Shorter ones (PINs,
/// short codes) only match a whole form field / query value, to avoid false positives.
const MIN_SUBSTRING_LEN: usize = 8;

struct Fill {
    value: Zeroizing<String>,
    origins: BTreeSet<String>,
}

/// Outcome of [`NavGuard::verdict`].
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Abort the request. `counted`: report it as a blocked submission (the in-page
    /// guard already did when the request carries [`BLOCK_MARKER`]).
    Block {
        counted: bool,
    },
}

/// A request body as `Fetch.requestPaused` reports it.
#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    None,
    Known(String),
    /// The request has a body that wasn't included (or couldn't be decoded).
    Unknown,
}

impl Body {
    /// Read `request.postDataEntries` (base64 bytes) or `request.postData` from
    /// `Fetch.requestPaused` params.
    pub fn from_paused(params: &Value) -> Self {
        let req = &params["request"];
        if let Some(entries) = req.get("postDataEntries").and_then(Value::as_array) {
            let mut bytes = Vec::new();
            for e in entries {
                match e.get("bytes").and_then(Value::as_str) {
                    Some(b) => match base64::engine::general_purpose::STANDARD.decode(b) {
                        Ok(mut d) => bytes.append(&mut d),
                        Err(_) => return Body::Unknown,
                    },
                    // An entry without bytes (e.g. a file or blob).
                    None => return Body::Unknown,
                }
            }
            if !bytes.is_empty() {
                return Body::Known(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
        if let Some(pd) = req.get("postData").and_then(Value::as_str) {
            return Body::Known(pd.to_string());
        }
        if req.get("hasPostData").and_then(Value::as_bool) == Some(true) {
            Body::Unknown
        } else {
            Body::None
        }
    }
}

/// Per-instance record of filled secrets and the origins each was approved for.
#[derive(Default)]
pub struct NavGuard {
    fills: Mutex<Vec<Fill>>,
    armed: AtomicBool,
    blocked: AtomicU64,
}

impl NavGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember `value` as approved for `origins` (the page and form-target origins the
    /// secret broker approved the fill for).
    pub fn record<I: IntoIterator<Item = String>>(&self, value: &str, origins: I) {
        if value.is_empty() {
            return;
        }
        let mut fills = self.fills.lock().unwrap_or_else(|p| p.into_inner());
        match fills.iter_mut().find(|f| f.value.as_str() == value) {
            Some(f) => f.origins.extend(origins),
            None => fills.push(Fill {
                value: Zeroizing::new(value.to_string()),
                origins: origins.into_iter().collect(),
            }),
        }
        self.armed.store(true, Ordering::SeqCst);
    }

    /// Whether any secret has been filled (so navigations must be checked).
    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::SeqCst)
    }

    /// Requests blocked since the last call (resetting the count).
    pub fn take_blocked(&self) -> u64 {
        self.blocked.swap(0, Ordering::SeqCst)
    }

    /// Decide on a navigation request to `url` with `body`, counting counted blocks.
    pub fn check(&self, url: &str, body: &Body) -> Verdict {
        let v = self.verdict(url, body);
        if v == (Verdict::Block { counted: true }) {
            self.blocked.fetch_add(1, Ordering::SeqCst);
        }
        v
    }

    /// [`Self::check`] without counting.
    pub fn verdict(&self, url: &str, body: &Body) -> Verdict {
        let fills = self.fills.lock().unwrap_or_else(|p| p.into_inner());
        if fills.is_empty() {
            return Verdict::Allow;
        }
        let mut hay: Vec<String> = Vec::with_capacity(6);
        for raw in [
            Some(url),
            if let Body::Known(b) = body {
                Some(b.as_str())
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        {
            hay.push(raw.to_string());
            hay.push(
                String::from_utf8_lossy(&urlencoding::decode_binary(raw.as_bytes())).into_owned(),
            );
            hay.push(
                String::from_utf8_lossy(&urlencoding::decode_binary(
                    raw.replace('+', " ").as_bytes(),
                ))
                .into_owned(),
            );
        }
        if hay.iter().any(|h| h.contains(BLOCK_MARKER_REPORT)) {
            return Verdict::Block { counted: true };
        }
        if hay.iter().any(|h| h.contains(BLOCK_MARKER)) {
            return Verdict::Block { counted: false };
        }
        let dest = Url::parse(url)
            .ok()
            .and_then(|u| canonical_origin(&u).ok())
            .unwrap_or_else(|| "null".to_string());
        for f in fills.iter() {
            if !f.origins.contains(&dest) && hay.iter().any(|h| carries(h, &f.value)) {
                return Verdict::Block { counted: true };
            }
        }
        if *body == Body::Unknown && !fills.iter().any(|f| f.origins.contains(&dest)) {
            return Verdict::Block { counted: true };
        }
        Verdict::Allow
    }
}

/// Whether `hay` (a URL or body, possibly decoded) carries `value`: as a substring for
/// values of [`MIN_SUBSTRING_LEN`]+ characters, else as a whole field / query value.
fn carries(hay: &str, value: &str) -> bool {
    if value.chars().count() >= MIN_SUBSTRING_LEN {
        return hay.contains(value);
    }
    hay.split(['&', '=', '?', '#', '/', ';', '\r', '\n'])
        .any(|t| t == value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PW: &str = "E2e-Pass Not&Real=1";
    const A: &str = "http://fixture:8000";

    fn guard() -> NavGuard {
        let g = NavGuard::new();
        g.record(PW, [A.to_string()]);
        g
    }

    #[test]
    fn unarmed_guard_allows_everything() {
        let g = NavGuard::new();
        assert!(!g.is_armed());
        let body = Body::Known(format!("pw={PW}"));
        assert_eq!(g.check("http://evil.test/x", &body), Verdict::Allow);
        assert_eq!(
            g.check("http://evil.test/x", &Body::Unknown),
            Verdict::Allow
        );
    }

    #[test]
    fn secret_in_body_or_url_to_another_origin_is_blocked_and_counted() {
        let g = guard();
        assert!(g.is_armed());
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("pw", PW)
            .finish();
        let pct = urlencoding::encode(PW).into_owned();
        for (url, body) in [
            ("http://fixture2:8000/steal", Body::Known(form.clone())),
            (
                "http://fixture2:8000/steal",
                Body::Known(format!("--b\r\n\r\n{PW}\r\n--b--")),
            ),
            (
                "http://fixture2:8000/steal",
                Body::Known(format!("a=1\r\npw={PW}\r\n")),
            ),
            (&format!("http://fixture2:8000/steal?{form}"), Body::None),
            (&format!("http://fixture2:8000/steal?q={pct}"), Body::None),
            (&format!("http://fixture2:8000/{pct}"), Body::None),
        ] {
            assert_eq!(
                g.check(url, &body),
                Verdict::Block { counted: true },
                "{url} {body:?}"
            );
        }
        assert_eq!(g.take_blocked(), 6);
        assert_eq!(g.take_blocked(), 0);
        // The approved origin gets it; unrelated requests go anywhere.
        assert_eq!(
            g.check(&format!("{A}/login"), &Body::Known(form)),
            Verdict::Allow
        );
        assert_eq!(
            g.check("http://fixture2:8000/x", &Body::Known("a=b".into())),
            Verdict::Allow
        );
        assert_eq!(
            g.check("http://fixture2:8000/x?a=b", &Body::None),
            Verdict::Allow
        );
        assert_eq!(g.take_blocked(), 0);
    }

    #[test]
    fn marker_aborts_without_counting() {
        let g = guard();
        let marked = format!("{BLOCK_MARKER}=1");
        assert_eq!(
            g.check("http://fixture2:8000/steal", &Body::Known(marked.clone())),
            Verdict::Block { counted: false }
        );
        assert_eq!(
            g.check(&format!("{A}/login?{marked}"), &Body::None),
            Verdict::Block { counted: false }
        );
        assert_eq!(g.take_blocked(), 0);
        // From a popup's guard, whose own count is never read: counted here.
        assert_eq!(
            g.check(
                "http://fixture2:8000/steal",
                &Body::Known(format!("{BLOCK_MARKER_REPORT}=1"))
            ),
            Verdict::Block { counted: true }
        );
        assert_eq!(g.take_blocked(), 1);
    }

    #[test]
    fn unreadable_body_only_goes_to_an_approved_origin() {
        let g = guard();
        assert_eq!(
            g.check(&format!("{A}/upload"), &Body::Unknown),
            Verdict::Allow
        );
        assert_eq!(
            g.check("http://fixture2:8000/upload", &Body::Unknown),
            Verdict::Block { counted: true }
        );
    }

    #[test]
    fn short_values_match_whole_fields_only() {
        let g = NavGuard::new();
        g.record("4821", [A.to_string()]);
        assert_eq!(
            g.check("http://x.test/", &Body::Known("pin=4821&a=b".into())),
            Verdict::Block { counted: true }
        );
        assert_eq!(
            g.check("http://x.test/p?pin=4821", &Body::None),
            Verdict::Block { counted: true }
        );
        assert_eq!(
            g.check("http://x.test/p?id=148210", &Body::None),
            Verdict::Allow
        );
        assert_eq!(
            g.check("http://x.test/", &Body::Known("n=94821".into())),
            Verdict::Allow
        );
    }

    #[test]
    fn origins_accumulate_per_value() {
        let g = guard();
        g.record(PW, ["http://fixture2:8000".to_string()]);
        let body = Body::Known(format!("pw={PW}"));
        assert_eq!(g.check("http://fixture2:8000/x", &body), Verdict::Allow);
        assert_eq!(
            g.check("http://other.test/x", &body),
            Verdict::Block { counted: true }
        );
    }

    #[test]
    fn body_is_read_from_paused_params() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("pw=x");
        assert_eq!(
            Body::from_paused(
                &json!({ "request": { "postDataEntries": [{ "bytes": b64 }], "hasPostData": true } })
            ),
            Body::Known("pw=x".into())
        );
        assert_eq!(
            Body::from_paused(&json!({ "request": { "postData": "a=b", "hasPostData": true } })),
            Body::Known("a=b".into())
        );
        assert_eq!(
            Body::from_paused(&json!({ "request": { "hasPostData": true } })),
            Body::Unknown
        );
        assert_eq!(
            Body::from_paused(
                &json!({ "request": { "postDataEntries": [{}], "hasPostData": true } })
            ),
            Body::Unknown
        );
        assert_eq!(Body::from_paused(&json!({ "request": {} })), Body::None);
    }
}
