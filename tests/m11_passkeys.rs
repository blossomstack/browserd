use std::sync::Arc;

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

use browserd::auth::sha256_prefixed_hex;
use browserd::backend::BrowserBackend;
use browserd::chromium::{ChromiumBackend, ChromiumLauncherManager};
use browserd::config::{ChromiumConfig, Config, McpAuthMode, McpClientConfig};
use browserd::secrets::{NewPasskey, SecretBroker};
use browserd::server::{build_router, AppState};
use browserd::session_jar::SessionJar;
use zeroize::Zeroizing;

fn make_app(
    secrets: Arc<SecretBroker>,
    mode: McpAuthMode,
    clients: Vec<McpClientConfig>,
) -> Router {
    let mut cfg = Config::default();
    cfg.server.admin_token = Some("admin-tok".to_string());
    cfg.mcp.mode = mode;
    cfg.mcp.clients = clients;
    let state = AppState::new(Arc::new(cfg), secrets, Some("admin-tok".to_string()));
    build_router(state)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn admin_passkey_endpoints_require_admin_and_never_leak_secrets() {
    let secrets = Arc::new(SecretBroker::new_in_memory());
    let client_tok = "bwd_restricted_client_token";
    let app = make_app(
        Arc::clone(&secrets),
        McpAuthMode::Enforce,
        vec![McpClientConfig {
            name: "agent-a".into(),
            token_sha256: sha256_prefixed_hex(client_tok),
            allowed_profiles: vec!["prof-a".into()],
            allow_ephemeral: false,
            allow_engines: vec!["chromium".into()],
            space_id: None,
        }],
    );

    let pk_b64 = B64_STD.encode(b"FAKE-PKCS8-PRIVATE-KEY-NEVER-LEAK");
    let cred_b64 = B64_URL.encode(b"FAKE-CREDENTIAL-ID-NEVER-LEAK");

    // 1. Unauthenticated -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/passkeys")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Restricted MCP client token -> 401 on admin passkey endpoints
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/passkeys")
                .header(header::AUTHORIZATION, format!("Bearer {client_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Admin PUT passkey for prof-a and prof-b
    let put_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/passkeys")
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "action": "put",
                        "rp_id": "github.com",
                        "credential_id": cred_b64,
                        "private_key_pkcs8": pk_b64,
                        "user_name": "alice",
                        "label": "Alice GitHub",
                        "sign_count": 2,
                        "profile": "prof-a"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_a.status(), StatusCode::OK);
    assert_eq!(
        put_a
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body_a = json_body(put_a).await;
    let body_a_str = body_a.to_string();
    assert!(!body_a_str.contains(&pk_b64));
    assert!(!body_a_str.contains(&cred_b64));
    let id_a = body_a["passkey"]["id"].as_str().unwrap().to_string();
    assert_eq!(body_a["passkey"]["rp_id"], "github.com");
    assert_eq!(body_a["passkey"]["sign_count"], 2);

    let put_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/passkeys")
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "action": "put",
                        "rp_id": "apple.com",
                        "credential_id": B64_URL.encode(b"APPLE-CRED-ID"),
                        "private_key_pkcs8": B64_STD.encode(b"APPLE-PKCS8-KEY"),
                        "profile": "prof-b"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_b.status(), StatusCode::OK);

    // 4. Admin GET /admin/passkeys returns metadata only (both entries)
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/passkeys")
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    assert_eq!(
        list_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let list_json = json_body(list_resp).await;
    assert_eq!(list_json["passkeys"].as_array().unwrap().len(), 2);
    assert!(!list_json.to_string().contains(&pk_b64));
    assert!(!list_json.to_string().contains(&cred_b64));

    // 5. MCP list_passkeys scopes to prof-a for restricted client and hides private key
    let mcp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {client_tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "list_passkeys",
                            "arguments": {}
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mcp_resp.status(), StatusCode::OK);
    let mcp_json = json_body(mcp_resp).await;
    let raw_mcp = mcp_json.to_string();
    assert!(!raw_mcp.contains(&pk_b64));
    assert!(!raw_mcp.contains(&cred_b64));
    let parsed = mcp_json
        .pointer("/result/structuredContent")
        .cloned()
        .or_else(|| {
            mcp_json
                .pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .and_then(|t| serde_json::from_str::<Value>(t).ok())
        })
        .unwrap_or_else(|| panic!("unexpected MCP response: {mcp_json}"));
    let pks = parsed["passkeys"].as_array().unwrap();
    assert_eq!(pks.len(), 1);
    assert_eq!(pks[0]["rp_id"], "github.com");

    // 6. Admin PATCH /admin/passkeys/{id} updates profile
    let patch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/admin/passkeys/{id_a}"))
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "profile": "prof-renamed" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    assert_eq!(
        patch_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        json_body(patch_resp).await["passkey"]["profile"],
        "prof-renamed"
    );

    // 7. Admin DELETE /admin/passkeys/{id}
    let del = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/admin/passkeys/{id_a}"))
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    assert_eq!(json_body(del).await["deleted"], true);
    assert_eq!(secrets.list_passkeys().len(), 1);
}

#[derive(Default)]
struct MockWebAuthnCdpState {
    enabled: bool,
    authenticator_options: Option<Value>,
    added_creds: Vec<Value>,
    removed_creds: Vec<String>,
    current_href: String,
    emit_added_on_next_eval: bool,
    emit_asserted_on_next_eval: bool,
}

async fn handle_mock_cdp_ws(ws: WebSocket, st: Arc<Mutex<MockWebAuthnCdpState>>) {
    let (mut sink, mut stream) = ws.split();
    let new_cred_id = B64_STD.encode(b"new-registered-cred-id");
    let new_pk = B64_STD.encode(b"new-registered-pkcs8-key");
    let gh_cred_id = B64_STD.encode(b"gh-cred-id-bytes");

    while let Some(Ok(Message::Text(txt))) = stream.next().await {
        let Ok(req) = serde_json::from_str::<Value>(txt.as_ref()) else {
            continue;
        };
        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));

        let result = match method {
            "WebAuthn.enable" => {
                st.lock().await.enabled = true;
                json!({})
            }
            "WebAuthn.addVirtualAuthenticator" => {
                st.lock().await.authenticator_options = params.get("options").cloned();
                json!({ "authenticatorId": "va-1" })
            }
            "WebAuthn.addCredential" => {
                if let Some(c) = params.get("credential") {
                    st.lock().await.added_creds.push(c.clone());
                }
                json!({})
            }
            "WebAuthn.removeCredential" => {
                if let Some(cid) = params.get("credentialId").and_then(Value::as_str) {
                    st.lock().await.removed_creds.push(cid.to_string());
                }
                json!({})
            }
            "WebAuthn.getCredentials" => json!({ "credentials": [] }),
            "Page.navigate" => {
                let url = params["url"].as_str().unwrap_or("").to_string();
                st.lock().await.current_href = url;
                // Emit load event
                let ev = json!({ "method": "Page.loadEventFired", "params": {} });
                let _ = sink.send(Message::Text(ev.to_string().into())).await;
                json!({})
            }
            "Runtime.evaluate" => {
                let expr = params["expression"].as_str().unwrap_or("");
                if expr == "window.location.href" {
                    let href = st.lock().await.current_href.clone();
                    json!({ "result": { "value": href } })
                } else if expr.contains("outerHTML") {
                    json!({ "result": { "value": "<html><body><h1>ok</h1></body></html>" } })
                } else {
                    json!({ "result": { "value": "{}" } })
                }
            }
            _ => json!({}),
        };

        let reply = json!({ "id": id, "result": result });
        let _ = sink.send(Message::Text(reply.to_string().into())).await;

        // Emit simulated WebAuthn events after navigation/injection for testing
        let (emit_added, emit_asserted) = {
            let mut g = st.lock().await;
            let a = g.emit_added_on_next_eval;
            let s = g.emit_asserted_on_next_eval;
            g.emit_added_on_next_eval = false;
            g.emit_asserted_on_next_eval = false;
            (a, s)
        };
        if emit_added {
            let ev = json!({
                "method": "WebAuthn.credentialAdded",
                "params": {
                    "authenticatorId": "va-1",
                    "credential": {
                        "credentialId": new_cred_id,
                        "isResidentCredential": true,
                        "rpId": "github.com",
                        "privateKey": new_pk,
                        "userHandle": B64_STD.encode(b"uh-new"),
                        "signCount": 0
                    }
                }
            });
            let _ = sink.send(Message::Text(ev.to_string().into())).await;
        }
        if emit_asserted {
            let ev = json!({
                "method": "WebAuthn.credentialAsserted",
                "params": {
                    "authenticatorId": "va-1",
                    "credential": {
                        "credentialId": gh_cred_id,
                        "isResidentCredential": true,
                        "rpId": "github.com",
                        "signCount": 9
                    }
                }
            });
            let _ = sink.send(Message::Text(ev.to_string().into())).await;
        }
    }
}

#[tokio::test]
async fn chromium_webauthn_scopes_by_rp_id_removes_on_switch_and_persists_events() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("secrets.vault.json");
    let secrets = Arc::new(SecretBroker::open_vault(vault_path.clone(), "pw".into()).unwrap());

    // Preload two passkeys: github.com and apple.com under profile "work"
    secrets
        .put_passkey(NewPasskey {
            rp_id: "github.com".into(),
            credential_id: B64_STD.encode(b"gh-cred-id-bytes"),
            private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"gh-pkcs8-key")),
            user_handle: Some(B64_STD.encode(b"gh-uh")),
            user_name: Some("octocat".into()),
            label: None,
            sign_count: 3,
            backup_eligibility: Some(true),
            backup_state: Some(true),
            profile: Some("work".into()),
        })
        .unwrap();
    secrets
        .put_passkey(NewPasskey {
            rp_id: "apple.com".into(),
            credential_id: B64_STD.encode(b"apple-cred-id-bytes"),
            private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"apple-pkcs8-key")),
            user_handle: Some(B64_STD.encode(b"apple-uh")),
            user_name: Some("tim".into()),
            label: None,
            sign_count: 1,
            backup_eligibility: None,
            backup_state: None,
            profile: Some("work".into()),
        })
        .unwrap();

    let cdp_state = Arc::new(Mutex::new(MockWebAuthnCdpState::default()));
    let app = Router::new()
        .route(
            "/sessions",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({ "id": "va-sess-1" })),
                )
            }),
        )
        .route("/sessions/{id}", delete(|| async { Json(json!({ "ok": true })) }))
        .route(
            "/cdp/{id}",
            get(|ws: WebSocketUpgrade, State(s): State<Arc<Mutex<MockWebAuthnCdpState>>>| async move {
                ws.on_upgrade(move |socket| handle_mock_cdp_ws(socket, s))
            }),
        )
        .with_state(Arc::clone(&cdp_state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let launcher = Arc::new(ChromiumLauncherManager::new(ChromiumConfig {
        launcher_url: Some(format!("http://{addr}")),
        ..ChromiumConfig::default()
    }));
    let mut cfg = Config::default();
    cfg.mcp.mode = McpAuthMode::Off;
    let mut backend = ChromiumBackend::with_secrets(
        Arc::new(cfg),
        launcher,
        Arc::new(SessionJar::new()),
        Arc::clone(&secrets),
        Some("work".into()),
        vec!["*".into()],
    );

    // Navigate to github.com -> ONLY github.com passkey injected, with backup flags preserved!
    backend.navigate("https://github.com/login").await.unwrap();
    {
        let st = cdp_state.lock().await;
        assert!(st.enabled);
        let opts = st.authenticator_options.as_ref().unwrap();
        assert_eq!(opts["protocol"], "ctap2");
        assert_eq!(opts["transport"], "internal");
        assert_eq!(opts["hasResidentKey"], true);
        assert_eq!(opts["hasUserVerification"], true);
        assert_eq!(opts["isUserVerified"], true);
        assert_eq!(opts["automaticPresenceSimulation"], true);
        assert_eq!(st.added_creds.len(), 1);
        assert_eq!(st.added_creds[0]["rpId"], "github.com");
        assert_eq!(st.added_creds[0]["signCount"], 3);
        assert_eq!(st.added_creds[0]["backupEligibility"], true);
        assert_eq!(st.added_creds[0]["backupState"], true);
    }

    // Trigger simulated credentialAdded + credentialAsserted events
    {
        let mut st = cdp_state.lock().await;
        st.emit_added_on_next_eval = true;
        st.emit_asserted_on_next_eval = true;
    }
    // Navigate to apple.com -> github.com passkey REMOVED, ONLY apple.com injected!
    backend.navigate("https://apple.com/").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    {
        let st = cdp_state.lock().await;
        // Both the preloaded github.com passkey and the newly registered one on github.com
        // must be removed when navigating to apple.com (unrelated rpId).
        assert!(st
            .removed_creds
            .contains(&B64_STD.encode(b"gh-cred-id-bytes")));
        assert!(!st
            .removed_creds
            .contains(&B64_STD.encode(b"apple-cred-id-bytes")));
        assert_eq!(st.added_creds.len(), 2);
        assert_eq!(st.added_creds[1]["rpId"], "apple.com");
    }

    backend.close().await.unwrap();
    server_task.abort();

    // Verify reopened vault contains the newly added passkey and bumped sign_count=9!
    let reopened = SecretBroker::open_vault(vault_path, "pw".into()).unwrap();
    let pks = reopened.list_passkeys();
    assert_eq!(
        pks.len(),
        3,
        "expected 2 initial + 1 newly registered passkey"
    );
    let gh_orig = pks
        .iter()
        .find(|p| p.rp_id == "github.com" && p.user_name.as_deref() == Some("octocat"))
        .unwrap();
    assert_eq!(gh_orig.sign_count, 9);
    let gh_new = pks
        .iter()
        .find(|p| p.rp_id == "github.com" && p.user_name.is_none())
        .unwrap();
    assert_eq!(gh_new.profile.as_deref(), Some("work"));
}

#[tokio::test]
async fn chromium_webauthn_isolates_profiles_and_ephemeral_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("secrets.vault.json");
    let secrets = Arc::new(SecretBroker::open_vault(vault_path.clone(), "pw".into()).unwrap());

    secrets
        .put_passkey(NewPasskey {
            rp_id: "google.com".into(),
            credential_id: B64_STD.encode(b"google-cred-a"),
            private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"google-pk-a")),
            user_handle: Some(B64_STD.encode(b"google-uh-a")),
            user_name: Some("admin@blossomstack.com".into()),
            label: None,
            sign_count: 1,
            backup_eligibility: Some(true),
            backup_state: Some(true),
            profile: Some("gcp-blossomstack".into()),
        })
        .unwrap();
    secrets
        .put_passkey(NewPasskey {
            rp_id: "google.com".into(),
            credential_id: B64_STD.encode(b"google-cred-b"),
            private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"google-pk-b")),
            user_handle: Some(B64_STD.encode(b"google-uh-b")),
            user_name: Some("marketing@blossomstack.com".into()),
            label: None,
            sign_count: 2,
            backup_eligibility: Some(false),
            backup_state: Some(false),
            profile: Some("gcp-marketing".into()),
        })
        .unwrap();
    secrets
        .put_passkey(NewPasskey {
            rp_id: "google.com".into(),
            credential_id: B64_STD.encode(b"google-cred-unscoped"),
            private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"google-pk-unscoped")),
            user_handle: Some(B64_STD.encode(b"google-uh-none")),
            user_name: Some("unscoped@example.com".into()),
            label: None,
            sign_count: 3,
            backup_eligibility: None,
            backup_state: None,
            profile: None,
        })
        .unwrap();

    let cdp_state = Arc::new(Mutex::new(MockWebAuthnCdpState::default()));
    let app = Router::new()
        .route(
            "/sessions",
            post(|| async { (StatusCode::CREATED, Json(json!({ "id": "va-sess-iso" }))) }),
        )
        .route(
            "/sessions/{id}",
            delete(|| async { Json(json!({ "ok": true })) }),
        )
        .route(
            "/cdp/{id}",
            get(
                |ws: WebSocketUpgrade, State(s): State<Arc<Mutex<MockWebAuthnCdpState>>>| async move {
                    ws.on_upgrade(move |socket| handle_mock_cdp_ws(socket, s))
                },
            ),
        )
        .with_state(Arc::clone(&cdp_state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let launcher = Arc::new(ChromiumLauncherManager::new(ChromiumConfig {
        launcher_url: Some(format!("http://{addr}")),
        ..ChromiumConfig::default()
    }));
    let mut cfg = Config::default();
    cfg.mcp.mode = McpAuthMode::Off;
    let cfg = Arc::new(cfg);

    // 1. Profile A sees ONLY A's google.com passkey.
    let mut backend_a = ChromiumBackend::with_secrets(
        Arc::clone(&cfg),
        Arc::clone(&launcher),
        Arc::new(SessionJar::new()),
        Arc::clone(&secrets),
        Some("gcp-blossomstack".into()),
        vec!["*".into()],
    );
    backend_a
        .navigate("https://accounts.google.com/signin")
        .await
        .unwrap();
    {
        let st = cdp_state.lock().await;
        assert_eq!(st.added_creds.len(), 1);
        assert_eq!(
            st.added_creds[0]["credentialId"],
            B64_STD.encode(b"google-cred-a")
        );
    }
    backend_a.close().await.unwrap();

    // 2. Profile B sees ONLY B's google.com passkey.
    cdp_state.lock().await.added_creds.clear();
    let mut backend_b = ChromiumBackend::with_secrets(
        Arc::clone(&cfg),
        Arc::clone(&launcher),
        Arc::new(SessionJar::new()),
        Arc::clone(&secrets),
        Some("gcp-marketing".into()),
        vec!["*".into()],
    );
    backend_b
        .navigate("https://accounts.google.com/signin")
        .await
        .unwrap();
    {
        let st = cdp_state.lock().await;
        assert_eq!(st.added_creds.len(), 1);
        assert_eq!(
            st.added_creds[0]["credentialId"],
            B64_STD.encode(b"google-cred-b")
        );
    }
    backend_b.close().await.unwrap();

    // 3. Ephemeral session (profile: None) receives ZERO passkeys and does NOT persist newly added ones.
    {
        let mut st = cdp_state.lock().await;
        st.added_creds.clear();
        st.emit_added_on_next_eval = true;
    }
    let mut backend_eph = ChromiumBackend::with_secrets(
        Arc::clone(&cfg),
        Arc::clone(&launcher),
        Arc::new(SessionJar::new()),
        Arc::clone(&secrets),
        None,
        vec!["*".into()],
    );
    backend_eph
        .navigate("https://accounts.google.com/signin")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    {
        let st = cdp_state.lock().await;
        assert!(
            st.added_creds.is_empty(),
            "ephemeral session must receive ZERO passkeys"
        );
    }
    backend_eph.close().await.unwrap();
    server_task.abort();

    // Reopen vault: still exactly the original 3 passkeys (ephemeral registration was NOT persisted).
    let reopened = SecretBroker::open_vault(vault_path, "pw".into()).unwrap();
    assert_eq!(reopened.list_passkeys().len(), 3);
}

fn test_passkey(rp_id: &str, cred: &[u8], user: &str, profile: Option<&str>) -> NewPasskey {
    NewPasskey {
        rp_id: rp_id.into(),
        credential_id: B64_STD.encode(cred),
        private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"test-pkcs8-key")),
        user_handle: Some(B64_STD.encode(b"test-uh")),
        user_name: Some(user.into()),
        label: None,
        sign_count: 1,
        backup_eligibility: None,
        backup_state: None,
        profile: profile.map(str::to_string),
    }
}

/// Regression: sessions created via `POST /admin/sessions` run with an unrestricted engine
/// policy, so the passkey scope must come from the profile the session actually loaded.
#[tokio::test]
async fn admin_created_named_session_injects_and_persists_its_profile_passkeys() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("secrets.vault.json");
    let secrets = Arc::new(SecretBroker::open_vault(vault_path.clone(), "pw".into()).unwrap());
    secrets
        .put_passkey(test_passkey(
            "github.com",
            b"gh-cred-id-bytes",
            "octocat",
            Some("work"),
        ))
        .unwrap();
    secrets
        .put_passkey(test_passkey(
            "github.com",
            b"gh-other-cred",
            "mallory",
            Some("other"),
        ))
        .unwrap();

    let cdp_state = Arc::new(Mutex::new(MockWebAuthnCdpState::default()));
    let mock = Router::new()
        .route(
            "/sessions",
            post(|| async { (StatusCode::CREATED, Json(json!({ "id": "va-sess-admin" }))) }),
        )
        .route(
            "/sessions/{id}",
            delete(|| async { Json(json!({ "ok": true })) }),
        )
        .route(
            "/cdp/{id}",
            get(
                |ws: WebSocketUpgrade, State(s): State<Arc<Mutex<MockWebAuthnCdpState>>>| async move {
                    ws.on_upgrade(move |socket| handle_mock_cdp_ws(socket, s))
                },
            ),
        )
        .with_state(Arc::clone(&cdp_state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock).await;
    });

    let mut cfg = Config::default();
    cfg.server.admin_token = Some("admin-tok".to_string());
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.mcp.mode = McpAuthMode::Off;
    cfg.chromium = ChromiumConfig {
        launcher_url: Some(format!("http://{addr}")),
        ..ChromiumConfig::default()
    };
    let state = AppState::new(
        Arc::new(cfg),
        Arc::clone(&secrets),
        Some("admin-tok".to_string()),
    );
    let app = build_router(state.clone());

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/sessions")
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "profile": "work",
                        "engine": "chromium",
                        "url": "https://github.com/login"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let sid = json_body(resp).await["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    {
        let st = cdp_state.lock().await;
        assert_eq!(
            st.added_creds.len(),
            1,
            "admin-created 'work' session must get exactly its own profile's passkey"
        );
        assert_eq!(
            st.added_creds[0]["credentialId"],
            B64_STD.encode(b"gh-cred-id-bytes")
        );
    }

    // A passkey registered in this session (e.g. during takeover) is saved under "work".
    cdp_state.lock().await.emit_added_on_next_eval = true;
    {
        let sess = state.get_session(&sid).await.unwrap();
        let mut guard = sess.lock().await;
        guard.navigate("https://github.com/settings").await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    state.close_session(&sid).await.unwrap();
    server_task.abort();

    let reopened = SecretBroker::open_vault(vault_path, "pw".into()).unwrap();
    let pks = reopened.list_passkeys();
    assert_eq!(pks.len(), 3, "new registration must be persisted");
    let new_pk = pks.iter().find(|p| p.user_name.is_none()).unwrap();
    assert_eq!(new_pk.profile.as_deref(), Some("work"));
}

#[tokio::test]
async fn passkey_profile_writes_reject_invalid_profile_names() {
    let secrets = Arc::new(SecretBroker::new_in_memory());
    let meta = secrets
        .put_passkey(test_passkey("github.com", b"cred-x", "alice", Some("good")))
        .unwrap();
    let app = make_app(Arc::clone(&secrets), McpAuthMode::Off, vec![]);

    async fn send(app: &Router, method: &str, uri: String, body: Value) -> StatusCode {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, "Bearer admin-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    let too_long = "a".repeat(65);
    for bad in ["../etc", "has space", "a/b", "x.y", too_long.as_str()] {
        let put = json!({
            "action": "put",
            "rp_id": "github.com",
            "credential_id": B64_URL.encode(b"cred-new"),
            "private_key_pkcs8": B64_STD.encode(b"pk"),
            "profile": bad
        });
        assert_eq!(
            send(&app, "POST", "/admin/passkeys".into(), put).await,
            StatusCode::BAD_REQUEST,
            "put with profile {bad:?}"
        );
        let set = json!({ "action": "set_profile", "id": meta.id, "profile": bad });
        assert_eq!(
            send(&app, "POST", "/admin/passkeys".into(), set).await,
            StatusCode::BAD_REQUEST,
            "set_profile with profile {bad:?}"
        );
        assert_eq!(
            send(
                &app,
                "PATCH",
                format!("/admin/passkeys/{}", meta.id),
                json!({ "profile": bad })
            )
            .await,
            StatusCode::BAD_REQUEST,
            "patch with profile {bad:?}"
        );
    }
    // Nothing was written.
    assert_eq!(secrets.list_passkeys().len(), 1);
    assert_eq!(
        secrets
            .get_passkey_metadata(&meta.id)
            .unwrap()
            .profile
            .as_deref(),
        Some("good")
    );

    // null still unassigns; valid names are accepted.
    assert_eq!(
        send(
            &app,
            "PATCH",
            format!("/admin/passkeys/{}", meta.id),
            json!({ "profile": null })
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        secrets.get_passkey_metadata(&meta.id).unwrap().profile,
        None
    );
    assert_eq!(
        send(
            &app,
            "POST",
            "/admin/passkeys".into(),
            json!({ "action": "set_profile", "id": meta.id, "profile": "new_prof-1" })
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        secrets
            .get_passkey_metadata(&meta.id)
            .unwrap()
            .profile
            .as_deref(),
        Some("new_prof-1")
    );
    assert!(secrets
        .set_passkey_profile(&meta.id, Some("bad name".into()))
        .is_err());
}
