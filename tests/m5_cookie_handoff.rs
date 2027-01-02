use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Html;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use url::Url;

use browserd::config::{Config, EngineMode};
use browserd::distiller::distill_html;
use browserd::secrets::SecretBroker;
use browserd::server::{build_router, AppState};
use browserd::session_jar::{parse_cookies_input, profile_file_path};

const ADMIN_TOKEN: &str = "m5-admin-token-xyz";
const CLEARANCE_VALUE: &str = "human-verified-cf-clearance-99999";
const HUMAN_UA: &str = "Mozilla/5.0 (Macintosh; HumanChrome/131.0)";

#[test]
fn challenge_detection_covers_common_gates_and_normal_pages() {
    let url = Url::parse("https://example.com/").unwrap();
    let empty_vals = HashMap::new();
    let empty_refs = HashSet::new();

    // 1. Cloudflare Turnstile
    let turnstile = distill_html(
        &url,
        r#"<html><head><title>Just a moment...</title></head><body><div class="cf-turnstile"></div></body></html>"#,
        &empty_vals,
        &empty_refs,
    );
    assert_eq!(
        turnstile.snapshot.challenge_detected.as_ref().unwrap().kind,
        "cloudflare_turnstile"
    );

    // 2. Google reCAPTCHA
    let recaptcha = distill_html(
        &url,
        r#"<html><head><script src="https://www.google.com/recaptcha/api.js"></script></head><body><div class="g-recaptcha"></div></body></html>"#,
        &empty_vals,
        &empty_refs,
    );
    assert_eq!(
        recaptcha.snapshot.challenge_detected.as_ref().unwrap().kind,
        "recaptcha"
    );

    // 3. hCaptcha
    let hcaptcha = distill_html(
        &url,
        r#"<html><body><div class="h-captcha" data-sitekey="abc"></div></body></html>"#,
        &empty_vals,
        &empty_refs,
    );
    assert_eq!(
        hcaptcha.snapshot.challenge_detected.as_ref().unwrap().kind,
        "hcaptcha"
    );

    // 4. Altcha
    let altcha = distill_html(
        &url,
        r#"<html><body><altcha-widget challengeurl="/c"></altcha-widget></body></html>"#,
        &empty_vals,
        &empty_refs,
    );
    assert_eq!(
        altcha.snapshot.challenge_detected.as_ref().unwrap().kind,
        "altcha"
    );

    // 5. Generic "Verify you are human"
    let human = distill_html(
        &url,
        r#"<html><body><h1>Please verify you are human to continue.</h1></body></html>"#,
        &empty_vals,
        &empty_refs,
    );
    assert_eq!(
        human.snapshot.challenge_detected.as_ref().unwrap().kind,
        "human_verification"
    );

    // 6. Normal page -> None and omitted from serialized JSON
    let normal = distill_html(
        &url,
        r#"<html><head><title>Docs</title></head><body><h1>Hello World</h1></body></html>"#,
        &empty_vals,
        &empty_refs,
    );
    assert!(normal.snapshot.challenge_detected.is_none());
    let serialized = serde_json::to_value(&normal.snapshot).unwrap();
    assert!(serialized.get("challenge_detected").is_none());
}

#[test]
fn cookie_parser_supports_header_json_and_netscape_formats() {
    let origin = "https://app.example.com";

    // 1. Raw Cookie: header string
    let hdr = parse_cookies_input("Cookie: cf_clearance=abc123; sid=xyz=456", origin).unwrap();
    assert_eq!(hdr.len(), 2);
    assert_eq!(hdr[0].name, "cf_clearance");
    assert_eq!(hdr[0].value, "abc123");
    assert_eq!(hdr[0].domain, "app.example.com");
    assert!(hdr[0].secure);
    assert_eq!(hdr[1].name, "sid");
    assert_eq!(hdr[1].value, "xyz=456");

    // 2. JSON array (Cookie-Editor / EditThisCookie / CDP style)
    let json_raw = r#"[
      {"name":"cf_clearance","value":"tok-json","domain":".example.com","path":"/","secure":true,"httpOnly":true,"expirationDate":1893456000},
      {"name":"prefs","value":"dark"}
    ]"#;
    let json_parsed = parse_cookies_input(json_raw, origin).unwrap();
    assert_eq!(json_parsed.len(), 2);
    assert_eq!(json_parsed[0].domain, "example.com");
    assert!(json_parsed[0].http_only);
    assert_eq!(json_parsed[0].expires, Some(1893456000));
    assert_eq!(json_parsed[1].domain, "app.example.com");
    assert!(
        !json_parsed[0].host_only,
        "leading-dot domain is a domain cookie"
    );
    assert!(json_parsed[1].host_only, "domain-less cookie is host-only");

    let chrome_ext = r#"[{"name":"a","value":"1","domain":"app.example.com","hostOnly":true,"sameSite":"no_restriction"},
      {"name":"b","value":"2","domain":".example.com","sameSite":"lax"}]"#;
    let ext = parse_cookies_input(chrome_ext, origin).unwrap();
    assert!(ext[0].host_only);
    assert_eq!(ext[0].same_site.as_deref(), Some("None"));
    assert!(!ext[1].host_only);
    assert_eq!(ext[1].same_site.as_deref(), Some("Lax"));

    // 3. Netscape cookies.txt
    let netscape = "\
# Netscape HTTP Cookie File
.example.com\tTRUE\t/\tTRUE\t1893456000\tcf_clearance\tnetscape-tok
#HttpOnly_app.example.com\tFALSE\t/app\tTRUE\t0\tsession_id\tsess-999
";
    let ns_parsed = parse_cookies_input(netscape, origin).unwrap();
    assert_eq!(ns_parsed.len(), 2);
    assert_eq!(ns_parsed[0].name, "cf_clearance");
    assert_eq!(ns_parsed[0].value, "netscape-tok");
    assert!(!ns_parsed[0].http_only);
    assert_eq!(ns_parsed[1].name, "session_id");
    assert_eq!(ns_parsed[1].path, "/app");
    assert!(ns_parsed[1].http_only);
}

#[tokio::test]
async fn end_to_end_challenge_handoff_cookie_import_and_profile_ua_persistence() {
    // Mock site requiring BOTH cf_clearance cookie AND matching User-Agent
    let site_app = Router::new().route(
        "/gated",
        get(|headers: HeaderMap| async move {
            let cookie = headers
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if cookie.contains(&format!("cf_clearance={CLEARANCE_VALUE}")) && ua == HUMAN_UA {
                Html("<html><head><title>Protected Content</title></head><body><h1>Welcome past the challenge!</h1></body></html>")
            } else {
                Html(r#"<html><head><title>Just a moment...</title></head><body><div class="cf-turnstile"></div><p>Verify you are human</p></body></html>"#)
            }
        }),
    );
    let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site_origin = format!("http://{}", site_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(site_listener, site_app).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;

    let state = AppState::new(
        Arc::new(cfg),
        Arc::new(SecretBroker::new_in_memory()),
        Some(ADMIN_TOKEN.to_string()),
    )
    .with_profile_passphrase(Some("m5-vault-pass".to_string()));

    let daemon_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon = format!("http://{}", daemon_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(daemon_listener, build_router(state))
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();

    // 1. Verify /mcp tools/list exposes all 13 tools including request_cookie_handoff & handoff_status
    let tools_resp: Value = client
        .post(format!("{daemon}/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 16);
    assert!(names.contains(&"request_cookie_handoff"));
    assert!(names.contains(&"handoff_status"));
    assert!(names.contains(&"request_human_takeover"));
    assert!(names.contains(&"list_downloads"));
    assert!(names.contains(&"list_passkeys"));

    // 2. Verify /ui includes Cookie Handoff panel
    let ui_html = client
        .get(format!("{daemon}/ui"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ui_html.contains("id=\"handoff\""));
    assert!(ui_html.contains("/admin/cookies"));
    assert!(ui_html.contains("navigator.userAgent"));

    // 3. Agent creates session with named profile & navigates to /gated -> detects Turnstile challenge
    let s1_resp: Value = client
        .post(format!("{daemon}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "session_create", "arguments": { "profile": "cf_profile" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid1 = s1_resp["result"]["structuredContent"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let nav1: Value = client
        .post(format!("{daemon}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "navigate", "arguments": { "session_id": sid1, "url": format!("{site_origin}/gated") } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snap1 = &nav1["result"]["structuredContent"];
    assert_eq!(snap1["challenge_detected"]["kind"], "cloudflare_turnstile");

    // 4. Agent requests human cookie handoff via MCP
    let ho_resp: Value = client
        .post(format!("{daemon}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "request_cookie_handoff",
                "arguments": { "session_id": sid1, "reason": "Cloudflare Turnstile challenge" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let handoff_id = ho_resp["result"]["structuredContent"]["handoff_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        ho_resp["result"]["structuredContent"]["ui_url"],
        "/ui#handoff"
    );

    // 5. GET /admin/handoffs requires Bearer auth and lists the pending handoff
    assert_eq!(
        client
            .get(format!("{daemon}/admin/handoffs"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let handoffs: Value = client
        .get(format!("{daemon}/admin/handoffs"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(handoffs["handoffs"][0]["id"], handoff_id);
    assert_eq!(handoffs["handoffs"][0]["status"], "pending");

    // 6. User fulfills handoff via POST /admin/cookies -> response NEVER echoes cookie values
    let import_resp = client
        .post(format!("{daemon}/admin/cookies"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "origin": site_origin,
            "cookies": format!("Cookie: cf_clearance={CLEARANCE_VALUE}; extra=1"),
            "user_agent": HUMAN_UA,
            "handoff_id": handoff_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::OK);
    let import_raw = import_resp.text().await.unwrap();
    assert!(!import_raw.contains(CLEARANCE_VALUE));
    let import_json: Value = serde_json::from_str(&import_raw).unwrap();
    assert_eq!(import_json["ok"], true);
    assert_eq!(import_json["imported_count"], 2);

    // 7. MCP handoff_status returns completed & never leaks cookie values
    let st_raw = client
        .post(format!("{daemon}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "handoff_status", "arguments": { "handoff_id": handoff_id } }
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!st_raw.contains(CLEARANCE_VALUE));
    let st_json: Value = serde_json::from_str(&st_raw).unwrap();
    assert_eq!(
        st_json["result"]["structuredContent"]["status"],
        "completed"
    );
    assert_eq!(st_json["result"]["structuredContent"]["imported_count"], 2);

    // 8. Live session immediately passes /gated with the injected cookie + User-Agent!
    let nav2: Value = client
        .post(format!("{daemon}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "navigate", "arguments": { "session_id": sid1, "url": format!("{site_origin}/gated") } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snap2 = &nav2["result"]["structuredContent"];
    assert_eq!(snap2["title"], "Protected Content");
    assert!(snap2.get("challenge_detected").is_none());

    // Close session 1
    let _ = client
        .delete(format!("{daemon}/sessions/{sid1}"))
        .send()
        .await
        .unwrap();

    // 9. Verify encrypted profile on disk has NO plaintext cookie or UA, and a brand-new session
    //    loading profile `cf_profile` restores BOTH cookie and User-Agent automatically!
    let prof_path = profile_file_path(dir.path(), "cf_profile").unwrap();
    let disk_raw = std::fs::read_to_string(&prof_path).unwrap();
    assert!(!disk_raw.contains(CLEARANCE_VALUE));
    assert!(!disk_raw.contains(HUMAN_UA));

    let s2_resp: Value = client
        .post(format!("{daemon}/sessions"))
        .json(&json!({ "profile": "cf_profile" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid2 = s2_resp["session_id"].as_str().unwrap();

    let nav3: Value = client
        .post(format!("{daemon}/sessions/{sid2}/navigate"))
        .json(&json!({ "url": format!("{site_origin}/gated") }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nav3["title"], "Protected Content");
    assert!(nav3["text"]
        .as_str()
        .unwrap()
        .contains("Welcome past the challenge!"));
}

#[tokio::test]
async fn pending_handoffs_survive_restart_without_storing_cookies() {
    let site_app = Router::new().route(
        "/gated",
        get(|| async {
            Html(r#"<html><head><title>Just a moment...</title></head><body><div class="cf-turnstile"></div></body></html>"#)
        }),
    );
    let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site_origin = format!("http://{}", site_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(site_listener, site_app).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;

    let client = reqwest::Client::new();

    // Instance 1: create session + request handoff -> persists to <data_dir>/handoffs.json
    let handoff_id = {
        let state1 = AppState::new(
            Arc::new(cfg.clone()),
            Arc::new(SecretBroker::new_in_memory()),
            Some(ADMIN_TOKEN.to_string()),
        )
        .with_profile_passphrase(Some("redeploy-pass".to_string()));
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d1 = format!("http://{}", l1.local_addr().unwrap());
        let srv1 = tokio::spawn(async move {
            axum::serve(l1, build_router(state1)).await.unwrap();
        });

        let s: Value = client
            .post(format!("{d1}/mcp"))
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "session_create", "arguments": { "profile": "redeploy_prof" } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sid = s["result"]["structuredContent"]["session_id"]
            .as_str()
            .unwrap();

        let _ = client
            .post(format!("{d1}/mcp"))
            .json(&json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "navigate", "arguments": { "session_id": sid, "url": format!("{site_origin}/gated") } }
            }))
            .send()
            .await
            .unwrap();

        let ho: Value = client
            .post(format!("{d1}/mcp"))
            .json(&json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "request_cookie_handoff", "arguments": { "session_id": sid, "reason": "Turnstile" } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        srv1.abort();
        ho["result"]["structuredContent"]["handoff_id"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let handoffs_path = dir.path().join("handoffs.json");
    assert!(handoffs_path.exists());

    // Instance 2 (simulated redeploy): handoff is reloaded from disk and can be fulfilled!
    let state2 = AppState::new(
        Arc::new(cfg.clone()),
        Arc::new(SecretBroker::new_in_memory()),
        Some(ADMIN_TOKEN.to_string()),
    )
    .with_profile_passphrase(Some("redeploy-pass".to_string()));
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d2 = format!("http://{}", l2.local_addr().unwrap());
    let srv2 = tokio::spawn(async move {
        axum::serve(l2, build_router(state2)).await.unwrap();
    });

    let list: Value = client
        .get(format!("{d2}/admin/handoffs"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["handoffs"][0]["id"], handoff_id);
    assert_eq!(list["handoffs"][0]["status"], "pending");

    // Fulfill after restart (old in-memory session is gone; persists into redeploy_prof)
    let fulfill = client
        .post(format!("{d2}/admin/cookies"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "origin": site_origin,
            "cookies": format!("cf_clearance={CLEARANCE_VALUE}"),
            "handoff_id": handoff_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fulfill.status(), StatusCode::OK);

    // handoffs.json MUST NEVER contain cookie values
    let persisted_raw = std::fs::read_to_string(&handoffs_path).unwrap();
    assert!(!persisted_raw.contains(CLEARANCE_VALUE));
    assert!(persisted_raw.contains("completed"));

    // MCP handoff_status reflects completed
    let st: Value = client
        .post(format!("{d2}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "handoff_status", "arguments": { "handoff_id": handoff_id } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st["result"]["structuredContent"]["status"], "completed");
    srv2.abort();
}
