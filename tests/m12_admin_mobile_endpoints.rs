use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, Response, StatusCode};
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;

use browserd::auth::sha256_prefixed_hex;
use browserd::config::{Config, McpAuthMode, McpClientConfig};
use browserd::secrets::SecretBroker;
use browserd::server::{build_router, AppState};
use browserd::session_jar::{SessionJar, StoredCookie};

const ADMIN_TOKEN: &str = "admin-tok-mobile-test";
const CLIENT_TOKEN: &str = "bwd_non_admin_mcp_client";
const PROFILE_PASS: &str = "test-vault-passphrase-123";

fn make_state(data_dir: std::path::PathBuf) -> AppState {
    let mut cfg = Config::default();
    cfg.server.data_dir = data_dir;
    cfg.server.admin_token = Some(ADMIN_TOKEN.to_string());
    cfg.server.vault_passphrase = Some(PROFILE_PASS.to_string());
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "restricted-agent".into(),
        token_sha256: sha256_prefixed_hex(CLIENT_TOKEN),
        allowed_profiles: vec!["*".into()],
        allow_ephemeral: true,
        allow_engines: vec!["http".into(), "lightpanda".into(), "chromium".into()],
        space_id: None,
    }];
    let secrets = Arc::new(SecretBroker::new_in_memory());
    AppState::new(Arc::new(cfg), secrets, Some(ADMIN_TOKEN.to_string()))
}

async fn json_body(resp: Response<Body>) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn assert_no_store(resp: &Response<Body>) {
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "expected Cache-Control: no-store header"
    );
}

fn seed_profile(data_dir: &std::path::Path, name: &str, cookie_val: &str) {
    let jar = SessionJar::new();
    jar.import_cookies(vec![StoredCookie {
        name: "sid".into(),
        value: cookie_val.into(),
        domain: "example.com".into(),
        path: "/".into(),
        secure: false,
        http_only: true,
        expires: None,
        same_site: None,
        host_only: false,
    }]);
    jar.save_profile(data_dir, name, PROFILE_PASS).unwrap();
}

#[tokio::test]
async fn admin_mobile_endpoints_require_admin_auth_and_no_store() {
    let dir = tempfile::tempdir().unwrap();
    let app = build_router(make_state(dir.path().to_path_buf()));

    let cases: &[(&str, &str)] = &[
        ("DELETE", "/admin/profiles/myprof"),
        ("GET", "/admin/sessions"),
        ("POST", "/admin/sessions"),
        ("DELETE", "/admin/sessions/nonexistent"),
    ];

    for (method, uri) in cases {
        // Missing Authorization header -> 401 + no-store
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(*method)
                    .uri(*uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri} without auth"
        );
        assert_no_store(&resp);

        // Non-admin MCP client token -> 401 + no-store
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(*method)
                    .uri(*uri)
                    .header(header::AUTHORIZATION, format!("Bearer {CLIENT_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri} with non-admin client token"
        );
        assert_no_store(&resp);
    }
}

#[tokio::test]
async fn delete_profile_validates_name_rejects_symlinks_checks_active_conflict_and_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let state = make_state(dir.path().to_path_buf());
    let app = build_router(state.clone());

    seed_profile(dir.path(), "work_prof", "secret-cookie-value-xyz");
    let enc_path = dir.path().join("profiles").join("work_prof.enc");
    assert!(enc_path.exists());

    // 1. Path traversal / invalid profile names rejected with 403 + no-store
    for bad in [
        "%2e%2e",
        "a%2fb",
        "a%5cb",
        "a%00b",
        "bad.name",
        "bad%20name",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/profiles/{bad}"))
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for profile name '{bad}'"
        );
        assert_no_store(&resp);
    }

    // 2. Symlink profile file rejected with 403 and target untouched
    #[cfg(unix)]
    {
        let target_dir = tempfile::tempdir().unwrap();
        let target_file = target_dir.path().join("precious.enc");
        std::fs::write(&target_file, b"keep-me").unwrap();
        let symlink_path = dir.path().join("profiles").join("evil_link.enc");
        std::os::unix::fs::symlink(&target_file, &symlink_path).unwrap();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/admin/profiles/evil_link")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_no_store(&resp);
        assert!(target_file.exists(), "symlink target must not be deleted");
        assert!(std::fs::symlink_metadata(&symlink_path).is_ok());
        std::fs::remove_file(&symlink_path).unwrap();
    }

    // 3. Active session using profile -> 409 Conflict + no-store
    let sid = state
        .create_session_with_profile(Some("work_prof".to_string()))
        .await
        .unwrap();

    let conflict_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/admin/profiles/work_prof")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    assert_no_store(&conflict_resp);
    assert!(enc_path.exists());

    // 4. Close session, then delete succeeds -> 200 { deleted: true, profile: "work_prof" }
    state.close_session(&sid).await.unwrap();

    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/admin/profiles/work_prof")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    assert_no_store(&del_resp);
    let body = json_body(del_resp).await;
    assert_eq!(body["deleted"], true);
    assert_eq!(body["profile"], "work_prof");
    assert!(!enc_path.exists());

    // 5. Deleting an already-absent profile -> 200 { deleted: false, profile: "work_prof" }
    let del_again = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/admin/profiles/work_prof")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_again.status(), StatusCode::OK);
    assert_no_store(&del_again);
    let body = json_body(del_again).await;
    assert_eq!(body["deleted"], false);
    assert_eq!(body["profile"], "work_prof");
}

#[tokio::test]
async fn admin_sessions_create_list_takeover_flag_and_delete() {
    // Local HTTP fixture that sets a sensitive cookie and has a title.
    let fixture_app = Router::new().route(
        "/dashboard",
        get(|| async {
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html")
                .header(
                    header::SET_COOKIE,
                    "session_secret=SUPER-SECRET-COOKIE-999; HttpOnly",
                )
                .body(Body::from(
                    "<html><head><title>Portal Dashboard</title></head><body><h1>Hi</h1></body></html>",
                ))
                .unwrap()
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, fixture_app).await.unwrap();
    });
    let target_url = format!("http://{addr}/dashboard");

    let dir = tempfile::tempdir().unwrap();
    let state = make_state(dir.path().to_path_buf());
    let app = build_router(state.clone());

    seed_profile(dir.path(), "mobile_prof", "PERSISTED-COOKIE-SECRET-777");

    // 1. Initially empty
    let list0 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/sessions")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list0.status(), StatusCode::OK);
    assert_no_store(&list0);
    assert_eq!(json_body(list0).await["sessions"], json!([]));

    // 2. Reject non-http(s) URL schemes without leaking a session
    for bad_url in ["file:///etc/passwd", "javascript:alert(1)", "not-a-url"] {
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/sessions")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "engine": "http", "url": bad_url }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST, "{bad_url}");
        assert_no_store(&bad_resp);
    }
    assert_eq!(state.session_count().await, 0);

    // 3. Create session with profile and URL -> 201 Created + metadata, zero cookie leakage
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/sessions")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "engine": "http",
                        "profile": "mobile_prof",
                        "url": target_url,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    assert_no_store(&create_resp);
    let created = json_body(create_resp).await;
    let created_str = created.to_string();
    assert!(!created_str.contains("SUPER-SECRET-COOKIE-999"));
    assert!(!created_str.contains("PERSISTED-COOKIE-SECRET-777"));
    let session_id = created["session_id"].as_str().unwrap().to_string();
    assert_eq!(created["engine"], "http");
    assert_eq!(created["profile"], "mobile_prof");
    assert_eq!(created["url"], target_url);
    assert_eq!(created["title"], "Portal Dashboard");
    assert_eq!(created["takeover_active"], false);
    assert!(created["created_at"].as_str().is_some());

    // 4. Mark takeover active and verify GET /admin/sessions reports takeover_active=true
    let (_issued, _replaced) = state
        .takeover
        .issue(session_id.clone(), "fake-launcher-id".to_string())
        .await;
    assert!(state.takeover.is_active(&session_id).await);

    let list1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/sessions")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list1.status(), StatusCode::OK);
    assert_no_store(&list1);
    let list_json = json_body(list1).await;
    let list_str = list_json.to_string();
    assert!(!list_str.contains("SUPER-SECRET-COOKIE-999"));
    assert!(!list_str.contains("PERSISTED-COOKIE-SECRET-777"));
    assert!(!list_str.contains("fake-launcher-id"));
    let sessions = list_json["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["id"], session_id);
    assert_eq!(sessions[0]["engine"], "http");
    assert_eq!(sessions[0]["profile"], "mobile_prof");
    assert_eq!(sessions[0]["url"], target_url);
    assert_eq!(sessions[0]["title"], "Portal Dashboard");
    assert_eq!(sessions[0]["takeover_active"], true);
    assert!(sessions[0]["created_at"].as_str().is_some());

    // 5. DELETE /admin/sessions/{id} stops active takeover and closes session
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/admin/sessions/{session_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    assert_no_store(&del_resp);
    let del_json = json_body(del_resp).await;
    assert_eq!(del_json["deleted"], true);
    assert_eq!(del_json["session_id"], session_id);
    assert!(!state.takeover.is_active(&session_id).await);
    assert_eq!(state.session_count().await, 0);

    // 6. Deleting again -> 404 Not Found + no-store
    let del_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/admin/sessions/{session_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_missing.status(), StatusCode::NOT_FOUND);
    assert_no_store(&del_missing);
}
