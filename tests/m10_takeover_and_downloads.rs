use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

use browserd::auth::sha256_prefixed_hex;
use browserd::config::{ChromiumConfig, Config, McpAuthMode, McpClientConfig, McpConfig};
use browserd::secrets::SecretBroker;
use browserd::server::{build_router, AppState};
use browserd::takeover::{TakeoverEndReason, TakeoverManager, TAKEOVER_CLAIM_COOKIE};

#[derive(Default)]
struct MockLauncherState {
    vnc_started: Vec<String>,
    vnc_stopped: Vec<String>,
    files: HashMap<(String, String), Vec<u8>>,
    symlinks: Vec<(String, String)>,
}

async fn spawn_mock_launcher() -> (String, Arc<Mutex<MockLauncherState>>) {
    let st = Arc::new(Mutex::new(MockLauncherState::default()));
    let app =
        Router::new()
            .route(
                "/sessions",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "launch-test-1",
                            "ws_path": "/cdp/launch-test-1",
                            "download_dir": "/tmp/chromium/downloads/browserd-dl-launch-test-1"
                        })),
                    )
                })
                .get(|| async { Json(json!({ "ids": ["launch-test-1"] })) }),
            )
            .route(
                "/sessions/{id}",
                delete(|| async { Json(json!({ "ok": true })) }),
            )
            .route(
                "/sessions/{id}/vnc",
                post(
                    |State(s): State<Arc<Mutex<MockLauncherState>>>,
                     AxumPath(id): AxumPath<String>| async move {
                        s.lock().await.vnc_started.push(id.clone());
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "ws_path": format!("/vnc/{id}"),
                                "display": 99,
                                "idle_timeout_secs": 300,
                                "max_ttl_secs": 900
                            })),
                        )
                    },
                )
                .delete(
                    |State(s): State<Arc<Mutex<MockLauncherState>>>,
                     AxumPath(id): AxumPath<String>| async move {
                        s.lock().await.vnc_stopped.push(id);
                        (StatusCode::OK, Json(json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/sessions/{id}/downloads",
                get(
                    |State(s): State<Arc<Mutex<MockLauncherState>>>,
                     AxumPath(id): AxumPath<String>| async move {
                        let st = s.lock().await;
                        let mut downloads = Vec::new();
                        for ((sid, name), bytes) in &st.files {
                            if sid == &id {
                                downloads.push(json!({
                                    "filename": name,
                                    "size_bytes": bytes.len(),
                                    "modified_at": "2027-01-02T00:00:00Z",
                                    "in_progress": name.ends_with(".crdownload"),
                                }));
                            }
                        }
                        downloads
                            .sort_by(|a, b| a["filename"].as_str().cmp(&b["filename"].as_str()));
                        Json(json!({ "downloads": downloads }))
                    },
                ),
            )
            .route(
                "/sessions/{id}/downloads/{filename}",
                get(
                    |State(s): State<Arc<Mutex<MockLauncherState>>>,
                     AxumPath((id, filename)): AxumPath<(String, String)>| async move {
                        let st = s.lock().await;
                        if st.symlinks.contains(&(id.clone(), filename.clone())) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(json!({ "error": "symlinks forbidden" })),
                            )
                                .into_response();
                        }
                        match st.files.get(&(id, filename)) {
                            Some(bytes) => (StatusCode::OK, bytes.clone()).into_response(),
                            None => (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })))
                                .into_response(),
                        }
                    },
                )
                .delete(
                    |State(s): State<Arc<Mutex<MockLauncherState>>>,
                     AxumPath((id, filename)): AxumPath<(String, String)>| async move {
                        let mut st = s.lock().await;
                        if st.symlinks.contains(&(id.clone(), filename.clone())) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(json!({ "error": "symlinks forbidden" })),
                            )
                                .into_response();
                        }
                        let deleted = st.files.remove(&(id, filename)).is_some();
                        (StatusCode::OK, Json(json!({ "deleted": deleted }))).into_response()
                    },
                ),
            )
            .route(
                "/cdp/{id}",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        use axum::extract::ws::Message;
                        while let Some(Ok(Message::Text(raw))) = socket.recv().await {
                            if let Ok(req) = serde_json::from_str::<Value>(&raw) {
                                let id = req.get("id").cloned().unwrap_or(Value::Null);
                                let method =
                                    req.get("method").and_then(Value::as_str).unwrap_or("");
                                let result = match method {
                                    "Target.createTarget" => json!({ "targetId": "t1" }),
                                    "Target.attachToTarget" => json!({ "sessionId": "s1" }),
                                    "Runtime.evaluate" => json!({ "result": { "value": "OK" } }),
                                    _ => json!({}),
                                };
                                let reply = json!({ "id": id, "result": result });
                                let _ = socket.send(Message::Text(reply.to_string().into())).await;
                            }
                        }
                    })
                }),
            )
            .with_state(Arc::clone(&st));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), st)
}

fn make_app_state(launcher_url: String) -> AppState {
    let mut cfg = Config::default();
    cfg.server.public_url = Some("https://browserd.lan.tthh.ca".to_string());
    cfg.chromium = ChromiumConfig {
        launcher_url: Some(launcher_url),
        launcher_token: Some("launcher-tok".to_string()),
        ..ChromiumConfig::default()
    };
    cfg.mcp = McpConfig {
        mode: McpAuthMode::Enforce,
        clients: vec![McpClientConfig {
            name: "agent".to_string(),
            token_sha256: sha256_prefixed_hex("agent-bearer-tok"),
            allowed_profiles: vec!["*".to_string()],
            allow_ephemeral: true,
            allow_engines: vec!["*".to_string()],
            space_id: None,
        }],
    };
    AppState::new(
        Arc::new(cfg),
        Arc::new(SecretBroker::new_in_memory()),
        Some("admin-secret-tok".to_string()),
    )
}

async fn create_chromium_session(app: &Router) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sessions")
                .header(header::AUTHORIZATION, "Bearer agent-bearer-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"engine":"chromium"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 4096).await.unwrap())
            .unwrap();
    body["session_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn takeover_lifecycle_single_use_mobile_ui_and_blocks_agent() {
    let (launcher_url, mock) = spawn_mock_launcher().await;
    let state = make_app_state(launcher_url);
    let app = build_router(state.clone());

    let sid = create_chromium_session(&app).await;

    // Request takeover via MCP tool.
    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "request_human_takeover",
            "arguments": { "session_id": sid, "reason": "CAPTCHA" }
        }
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer agent-bearer-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(mcp_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 8192).await.unwrap())
            .unwrap();
    let structured = &body["result"]["structuredContent"];
    assert!(!structured.is_null(), "unexpected mcp response: {body}");
    let rel = structured["relative_url"].as_str().unwrap().to_string();
    let full = structured["takeover_url"].as_str().unwrap().to_string();
    assert!(full.starts_with("https://browserd.lan.tthh.ca/takeover/"));
    assert_eq!(structured["reason"].as_str(), Some("CAPTCHA"));
    assert_eq!(mock.lock().await.vnc_started, vec!["launch-test-1"]);

    // While takeover is active, agent REST actions return 409 Conflict (TAKEOVER_ACTIVE).
    let snap_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/sessions/{sid}/snapshot"))
                .header(header::AUTHORIZATION, "Bearer agent-bearer-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snap_resp.status(), StatusCode::CONFLICT);
    let snap_err = String::from_utf8(
        axum::body::to_bytes(snap_resp.into_body(), 4096)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(snap_err.contains("TAKEOVER_ACTIVE"));

    // Unknown token -> 404 with Cache-Control: no-store.
    let unknown_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/takeover/{}/", "a".repeat(64)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        unknown_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // First claim succeeds, sets HttpOnly claim cookie, and serves mobile-friendly noVNC page.
    let page_resp = app
        .clone()
        .oneshot(Request::builder().uri(&rel).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    assert_eq!(
        page_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        page_resp
            .headers()
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let csp = page_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "unexpected CSP: {csp}"
    );
    let set_cookie = page_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains(TAKEOVER_CLAIM_COOKIE));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_kv = set_cookie.split(';').next().unwrap().to_string();

    let html = String::from_utf8(
        axum::body::to_bytes(page_resp.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("viewport-fit=cover"));
    assert!(html.contains("100dvh"));
    assert!(html.contains("Keyboard"));
    assert!(html.contains("Paste"));
    assert!(html.contains("Done — Resume Agent"));
    assert!(html.contains("scaleViewport = true"));

    // Reloading with the matching claim cookie succeeds (200 OK, no Set-Cookie needed).
    let reload_with_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&rel)
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reload_with_cookie.status(), StatusCode::OK);
    assert!(reload_with_cookie
        .headers()
        .get(header::SET_COOKIE)
        .is_none());

    // Second claim without cookie is rejected with 410 Gone (no-store).
    let second_claim = app
        .clone()
        .oneshot(Request::builder().uri(&rel).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(second_claim.status(), StatusCode::GONE);
    assert_eq!(
        second_claim
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Cross-origin WebSocket upgrade is rejected with 403 (CSWSH protection).
    let bad_ws = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{rel}ws"))
                .header(header::HOST, "browserd.lan.tthh.ca")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::COOKIE, &cookie_kv)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ws.status(), StatusCode::FORBIDDEN);

    // /done cross-origin request is rejected with 403.
    let done_cross_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("{rel}done"))
                .header(header::ORIGIN, "https://evil.example")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(done_cross_origin.status(), StatusCode::FORBIDDEN);

    // /done without claim cookie (even same-origin) is rejected with 410 Gone.
    let done_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("{rel}done"))
                .header(header::ORIGIN, "https://browserd.lan.tthh.ca")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(done_bad.status(), StatusCode::GONE);

    // /done with claim cookie and matching Origin succeeds, stops x11vnc, and invalidates token.
    let done_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("{rel}done"))
                .header(header::ORIGIN, "https://browserd.lan.tthh.ca")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(done_ok.status(), StatusCode::OK);
    // Claim restarted x11vnc once (stop+start); Done stops it again.
    assert_eq!(
        mock.lock().await.vnc_stopped,
        vec!["launch-test-1", "launch-test-1"]
    );

    // Token reuse after /done returns 410 Gone (both without and WITH the claim cookie).
    let reused = app
        .clone()
        .oneshot(Request::builder().uri(&rel).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(reused.status(), StatusCode::GONE);
    let reused_with_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&rel)
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reused_with_cookie.status(), StatusCode::GONE);
    assert!(state.takeover.ensure_not_active(&sid).await.is_ok());
}

#[tokio::test]
async fn downloads_metadata_only_mcp_and_admin_only_fetch_delete() {
    let (launcher_url, mock) = spawn_mock_launcher().await;
    let state = make_app_state(launcher_url);
    let app = build_router(state.clone());

    let sid = create_chromium_session(&app).await;
    // Trigger Chromium connection so launcher_session_id is populated.
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/sessions/{sid}/takeover"))
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let _ = state
        .takeover
        .cancel_for_session(&sid, TakeoverEndReason::SessionClosed)
        .await;

    let key_bytes = b"-----BEGIN PRIVATE KEY-----\nSECRET_APPLE_P8\n-----END PRIVATE KEY-----\n";
    {
        let mut m = mock.lock().await;
        m.files.insert(
            (
                "launch-test-1".to_string(),
                "AuthKey_TEST1234.p8".to_string(),
            ),
            key_bytes.to_vec(),
        );
        m.symlinks
            .push(("launch-test-1".to_string(), "evil-link.p8".to_string()));
    }

    // MCP list_downloads returns metadata ONLY (never file contents!).
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "list_downloads",
            "arguments": { "session_id": sid }
        }
    });
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, "Bearer agent-bearer-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(list_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_raw = String::from_utf8(
        axum::body::to_bytes(list_resp.into_body(), 8192)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        list_raw.contains("AuthKey_TEST1234.p8"),
        "unexpected list_downloads response: {list_raw}"
    );
    assert!(!list_raw.contains("SECRET_APPLE_P8"));
    assert!(!list_raw.contains("BEGIN PRIVATE KEY"));

    // Download fetch/delete reject missing token and non-admin MCP token.
    for tok in [None, Some("Bearer agent-bearer-tok")] {
        let mut b =
            Request::builder().uri(format!("/v1/sessions/{sid}/downloads/AuthKey_TEST1234.p8"));
        if let Some(t) = tok {
            b = b.header(header::AUTHORIZATION, t);
        }
        let r = app
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let mut db = Request::builder()
            .method("DELETE")
            .uri(format!("/v1/sessions/{sid}/downloads/AuthKey_TEST1234.p8"));
        if let Some(t) = tok {
            db = db.header(header::AUTHORIZATION, t);
        }
        let dr = app
            .clone()
            .oneshot(db.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(dr.status(), StatusCode::UNAUTHORIZED);
    }

    // Path traversal refused.
    let trav = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{sid}/downloads/..%2Fsecret"))
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trav.status(), StatusCode::BAD_REQUEST);

    // Symlink refused with 403.
    let sym = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{sid}/downloads/evil-link.p8"))
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sym.status(), StatusCode::FORBIDDEN);

    // Admin fetch returns raw bytes with Cache-Control: no-store.
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{sid}/downloads/AuthKey_TEST1234.p8"))
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        get_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let fetched = axum::body::to_bytes(get_resp.into_body(), 8192)
        .await
        .unwrap();
    assert_eq!(&fetched[..], key_bytes);

    // Admin delete removes file.
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/sessions/{sid}/downloads/AuthKey_TEST1234.p8"))
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let del_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(del_resp.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(del_body["deleted"], true);
}

const BROWSER_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) \
                          AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";

/// Issue a takeover via the admin API; returns the full admin JSON response.
async fn admin_issue_takeover(app: &Router, sid: &str) -> Value {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/sessions/{sid}/takeover"))
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 8192).await.unwrap()).unwrap()
}

async fn get_page(
    app: &Router,
    method: &str,
    uri: &str,
    ua: &str,
) -> (StatusCode, Option<String>, String) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::USER_AGENT, ua)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string());
    let body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, set_cookie, body)
}

#[tokio::test]
async fn head_and_link_preview_bots_do_not_redeem_token() {
    let (launcher_url, _mock) = spawn_mock_launcher().await;
    let state = make_app_state(launcher_url);
    let app = build_router(state.clone());
    let sid = create_chromium_session(&app).await;
    let issued = admin_issue_takeover(&app, &sid).await;
    let rel = issued["relative_url"].as_str().unwrap().to_string();
    let token = rel
        .trim_start_matches("/takeover/")
        .trim_end_matches('/')
        .to_string();

    // HEAD (from any UA) never redeems.
    for _ in 0..3 {
        let (status, cookie, _) = get_page(&app, "HEAD", &rel, BROWSER_UA).await;
        assert_eq!(status, StatusCode::OK);
        assert!(cookie.is_none());
    }

    // Unfurl bots get a static preview page with no secrets and no claim cookie.
    for ua in [
        "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        "Twitterbot/1.0",
        "facebookexternalhit/1.1",
        "TelegramBot (like TwitterBot)",
        "WhatsApp/2.23.20.0 A",
        "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        "Mozilla/5.0 (Macintosh) AppleWebKit/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    ] {
        let (status, cookie, body) = get_page(&app, "GET", &rel, ua).await;
        assert_eq!(status, StatusCode::OK, "{ua}");
        assert!(cookie.is_none(), "{ua} got a claim cookie");
        assert!(body.contains("one-time browserd takeover link"), "{ua}");
        assert!(!body.contains(&token), "{ua}: preview leaked the token");
        assert!(!body.contains("rfb.js"), "{ua}: preview served the viewer");
    }

    // The real browser still redeems the (single-use) token afterwards.
    let (status, cookie, body) = get_page(&app, "GET", &rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie.unwrap().contains(TAKEOVER_CLAIM_COOKIE));
    assert!(body.contains("rfb.js"));

    // A spoofed bot UA can never get the viewer or a cookie: it only skips redemption.
    let (status, cookie, body) = get_page(&app, "GET", &rel, "Slackbot 1.0").await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie.is_none());
    assert!(!body.contains("rfb.js"));

    // Still single-use for real browsers.
    let (status, cookie, body) = get_page(&app, "GET", &rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(cookie.is_none());
    assert!(body.contains("data-category=\"already_used\""), "{body}");
}

#[tokio::test]
async fn token_ttl_defaults_to_15_minutes_and_is_configurable() {
    assert_eq!(ChromiumConfig::default().takeover_token_ttl_secs, 900);

    let (launcher_url, _mock) = spawn_mock_launcher().await;
    let state = make_app_state(launcher_url.clone());
    assert_eq!(
        state.takeover.token_ttl(),
        std::time::Duration::from_secs(900)
    );
    let app = build_router(state.clone());
    let sid = create_chromium_session(&app).await;
    let issued = admin_issue_takeover(&app, &sid).await;
    assert_eq!(issued["token_ttl_secs"], 900);
    assert!(issued["expires_at"].as_str().is_some());

    let mut cfg = (*make_app_state(launcher_url.clone()).config).clone();
    cfg.chromium.takeover_token_ttl_secs = 1800;
    let state = AppState::new(
        Arc::new(cfg),
        Arc::new(SecretBroker::new_in_memory()),
        Some("admin-secret-tok".to_string()),
    );
    assert_eq!(
        state.takeover.token_ttl(),
        std::time::Duration::from_secs(1800)
    );
    let app = build_router(state);
    let sid = create_chromium_session(&app).await;
    let issued = admin_issue_takeover(&app, &sid).await;
    assert_eq!(issued["token_ttl_secs"], 1800);
}

#[tokio::test]
async fn idle_reaper_exempts_session_while_takeover_pending() {
    let (launcher_url, mock) = spawn_mock_launcher().await;
    let mut cfg = (*make_app_state(launcher_url).config).clone();
    // Every session is "idle" on every tick.
    cfg.server.idle_timeout_secs = 0;
    let mut state = AppState::new(
        Arc::new(cfg),
        Arc::new(SecretBroker::new_in_memory()),
        Some("admin-secret-tok".to_string()),
    );
    state.takeover = Arc::new(TakeoverManager::new(
        std::time::Duration::from_millis(300),
        std::time::Duration::from_secs(60),
        std::time::Duration::from_secs(60),
    ));
    let app = build_router(state.clone());
    let sid = create_chromium_session(&app).await;
    let issued = admin_issue_takeover(&app, &sid).await;
    let rel = issued["relative_url"].as_str().unwrap().to_string();

    // Pending takeover: not reaped, and the launcher's x11vnc/Chromium are kept alive.
    let started_before = mock.lock().await.vnc_started.len();
    assert_eq!(state.reap_idle().await, 0);
    assert_eq!(state.session_count().await, 1);
    assert!(mock.lock().await.vnc_started.len() > started_before);

    // Bounded: once the unopened-token TTL passes, the takeover ends and the session is
    // reaped normally.
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    assert_eq!(state.reap_idle().await, 1);
    assert_eq!(state.session_count().await, 0);
    let (status, _, body) = get_page(&app, "GET", &rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(body.contains("data-reason=\"token_ttl\""), "{body}");
    assert!(body.contains("Takeover link expired"));

    // Without a takeover the same session is reaped on the first tick.
    let sid2 = create_chromium_session(&app).await;
    assert!(!sid2.is_empty());
    assert_eq!(state.reap_idle().await, 1);
    assert_eq!(state.session_count().await, 0);
}

#[tokio::test]
async fn idle_reaper_exempts_session_while_takeover_active() {
    let (launcher_url, _mock) = spawn_mock_launcher().await;
    let mut cfg = (*make_app_state(launcher_url).config).clone();
    cfg.server.idle_timeout_secs = 0;
    let state = AppState::new(
        Arc::new(cfg),
        Arc::new(SecretBroker::new_in_memory()),
        Some("admin-secret-tok".to_string()),
    );
    let app = build_router(state.clone());
    let sid = create_chromium_session(&app).await;
    let issued = admin_issue_takeover(&app, &sid).await;
    let rel = issued["relative_url"].as_str().unwrap().to_string();
    let (status, cookie, _) = get_page(&app, "GET", &rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie.is_some());

    assert_eq!(state.reap_idle().await, 0);
    assert_eq!(state.session_count().await, 1);
    assert!(state.takeover.is_active(&sid).await);
}

#[tokio::test]
async fn ended_link_page_states_each_reason() {
    let (launcher_url, _mock) = spawn_mock_launcher().await;
    let state = make_app_state(launcher_url);
    let app = build_router(state.clone());

    // Not found.
    let (status, _, body) = get_page(
        &app,
        "GET",
        &format!("/takeover/{}/", "c".repeat(64)),
        BROWSER_UA,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("data-category=\"not_found\""), "{body}");
    assert!(body.contains("Takeover link not found"));

    // Session closed (agent/admin DELETE) while the link is still pending.
    let sid = create_chromium_session(&app).await;
    let rel = admin_issue_takeover(&app, &sid).await["relative_url"]
        .as_str()
        .unwrap()
        .to_string();
    let del = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/sessions/{sid}"))
                .header(header::AUTHORIZATION, "Bearer agent-bearer-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(del.status().is_success(), "{}", del.status());
    let (status, _, body) = get_page(&app, "GET", &rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(body.contains("data-reason=\"session_closed\""), "{body}");
    assert!(body.contains("Browser session closed"));

    // Session reaped while the link is pending.
    let sid = create_chromium_session(&app).await;
    let rel = admin_issue_takeover(&app, &sid).await["relative_url"]
        .as_str()
        .unwrap()
        .to_string();
    state
        .close_session_with_reason(&sid, TakeoverEndReason::SessionReaped)
        .await
        .unwrap();
    let (status, _, body) = get_page(&app, "GET", &rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(body.contains("data-reason=\"session_reaped\""), "{body}");
    assert!(body.contains("data-category=\"session_closed\""));

    // Superseded by a newer link.
    let sid = create_chromium_session(&app).await;
    let old_rel = admin_issue_takeover(&app, &sid).await["relative_url"]
        .as_str()
        .unwrap()
        .to_string();
    let new_rel = admin_issue_takeover(&app, &sid).await["relative_url"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = get_page(&app, "GET", &old_rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(body.contains("data-reason=\"superseded\""), "{body}");

    // Already used: claimed elsewhere, then completed via Done.
    let (status, cookie, _) = get_page(&app, "GET", &new_rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::OK);
    let cookie_kv = cookie.unwrap().split(';').next().unwrap().to_string();
    let (status, _, body) = get_page(&app, "GET", &new_rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(body.contains("data-reason=\"claimed_elsewhere\""), "{body}");
    assert!(body.contains("Takeover link already used"));
    let done = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("{new_rel}done"))
                .header(header::ORIGIN, "https://browserd.lan.tthh.ca")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::OK);
    let (status, _, body) = get_page(&app, "GET", &new_rel, BROWSER_UA).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(body.contains("data-reason=\"done\""), "{body}");
    assert!(body.contains("data-category=\"already_used\""));

    // JSON endpoints carry the same machine-readable reason.
    let done_again = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("{new_rel}done"))
                .header(header::ORIGIN, "https://browserd.lan.tthh.ca")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(done_again.status(), StatusCode::GONE);
    let j: Value = serde_json::from_slice(
        &axum::body::to_bytes(done_again.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(j["reason"], "done");
    assert_eq!(j["category"], "already_used");
}
