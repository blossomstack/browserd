use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::backend::{BrowserBackend, Tier0HttpBackend};
use crate::config::Config;
use crate::error::{BrowserError, Result};
use crate::secrets::{SecretBroker, SecretKind};

pub type SharedBackend = Arc<Mutex<Box<dyn BrowserBackend>>>;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub secrets: Arc<SecretBroker>,
    pub sessions: Arc<RwLock<HashMap<String, SharedBackend>>>,
    pub admin_token: Option<String>,
}

impl AppState {
    pub fn new(config: Arc<Config>, secrets: Arc<SecretBroker>, admin_token: Option<String>) -> Self {
        Self {
            config,
            secrets,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            admin_token,
        }
    }

    pub async fn create_session(&self) -> String {
        let id = Uuid::new_v4().to_string();
        let backend: Box<dyn BrowserBackend> = Box::new(Tier0HttpBackend::new(Arc::clone(&self.config)));
        let mut sessions = self.sessions.write().await;
        sessions.insert(id.clone(), Arc::new(Mutex::new(backend)));
        id
    }

    pub async fn get_session(&self, id: &str) -> Result<SharedBackend> {
        let sessions = self.sessions.read().await;
        sessions
            .get(id)
            .cloned()
            .ok_or_else(|| BrowserError::SessionNotFound(id.to_string()))
    }

    pub async fn close_session(&self, id: &str) -> Result<()> {
        let removed = {
            let mut sessions = self.sessions.write().await;
            sessions.remove(id)
        };
        let Some(sess) = removed else {
            return Err(BrowserError::SessionNotFound(id.to_string()));
        };
        let mut guard = sess.lock().await;
        guard.close().await?;
        Ok(())
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/sessions", post(create_session_handler))
        .route("/sessions/{id}", delete(close_session_handler))
        .route("/sessions/{id}/navigate", post(navigate_handler))
        .route("/sessions/{id}/snapshot", get(snapshot_handler))
        .route("/sessions/{id}/click", post(click_handler))
        .route("/sessions/{id}/fill", post(fill_handler))
        .route("/sessions/{id}/fill_secret", post(fill_secret_handler))
        .route("/sessions/{id}/submit", post(submit_handler))
        .route("/sessions/{id}/cookies", get(cookies_handler))
        .route("/secrets", get(list_secrets_handler))
        .route("/admin/secrets", post(admin_secrets_handler))
        .route("/mcp", post(mcp_http_handler))
        .with_state(state)
}

fn scrubbed_json<T: Serialize>(state: &AppState, status: StatusCode, payload: &T) -> Response {
    let mut val = serde_json::to_value(payload).unwrap_or_else(|_| json!({ "error": "serialization error" }));
    state.secrets.scrub_json(&mut val);
    (status, Json(val)).into_response()
}

fn scrubbed_error(state: &AppState, err: BrowserError) -> Response {
    let status = err.status_code();
    let msg = state.secrets.scrub_str(&err.to_string());
    (status, Json(json!({ "error": msg }))).into_response()
}

async fn health_handler(State(state): State<AppState>) -> Response {
    let count = state.sessions.read().await.len();
    scrubbed_json(
        &state,
        StatusCode::OK,
        &json!({
            "status": "ok",
            "service": "browserd",
            "version": env!("CARGO_PKG_VERSION"),
            "sessions": count
        }),
    )
}

async fn create_session_handler(State(state): State<AppState>) -> Response {
    let session_id = state.create_session().await;
    scrubbed_json(
        &state,
        StatusCode::CREATED,
        &json!({ "session_id": session_id }),
    )
}

async fn close_session_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    match state.close_session(&id).await {
        Ok(()) => scrubbed_json(&state, StatusCode::OK, &json!({ "ok": true })),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct NavigateReq {
    url: String,
}

async fn navigate_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<NavigateReq>,
) -> Response {
    let sess = match state.get_session(&id).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    let mut guard = sess.lock().await;
    match guard.navigate(&req.url).await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn snapshot_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let sess = match state.get_session(&id).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    let guard = sess.lock().await;
    match guard.snapshot().await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct ClickReq {
    #[serde(rename = "ref")]
    ref_id: String,
}

async fn click_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ClickReq>,
) -> Response {
    let sess = match state.get_session(&id).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    let mut guard = sess.lock().await;
    match guard.click(&req.ref_id).await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct FillReq {
    #[serde(rename = "ref")]
    ref_id: String,
    value: String,
}

async fn fill_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<FillReq>,
) -> Response {
    let sess = match state.get_session(&id).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    let mut guard = sess.lock().await;
    match guard.fill(&req.ref_id, &req.value).await {
        Ok(()) => scrubbed_json(&state, StatusCode::OK, &json!({ "ok": true })),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct FillSecretReq {
    #[serde(rename = "ref")]
    ref_id: String,
    secret_handle: String,
}

async fn fill_secret_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<FillSecretReq>,
) -> Response {
    let sess = match state.get_session(&id).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    let mut guard = sess.lock().await;
    match guard
        .fill_secret(&req.ref_id, &req.secret_handle, &state.secrets)
        .await
    {
        Ok(()) => scrubbed_json(&state, StatusCode::OK, &json!({ "ok": true })),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize, Default)]
struct SubmitReq {
    #[serde(rename = "ref")]
    ref_id: Option<String>,
}

async fn submit_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Option<Json<SubmitReq>>,
) -> Response {
    let sess = match state.get_session(&id).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    let ref_id = req.and_then(|Json(r)| r.ref_id);
    let mut guard = sess.lock().await;
    match guard.submit(ref_id.as_deref()).await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn cookies_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let sess = match state.get_session(&id).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    let guard = sess.lock().await;
    match guard.cookies().await {
        Ok(cookies) => scrubbed_json(&state, StatusCode::OK, &json!({ "cookies": cookies })),
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn list_secrets_handler(State(state): State<AppState>) -> Response {
    let secrets = state.secrets.list_metadata();
    scrubbed_json(&state, StatusCode::OK, &json!({ "secrets": secrets }))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
enum AdminSecretReq {
    Put {
        handle: String,
        kind: SecretKind,
        value: String,
        allowed_origins: Vec<String>,
        #[serde(default)]
        ttl_secs: Option<i64>,
        #[serde(default)]
        ephemeral: bool,
    },
    Delete {
        handle: String,
    },
}

fn verify_admin_auth(state: &AppState, headers: &HeaderMap) -> Result<()> {
    let Some(ref expected) = state.admin_token else {
        return Err(BrowserError::Unauthorized(
            "admin endpoint disabled (no admin_token configured)".to_string(),
        ));
    };
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| BrowserError::Unauthorized("missing Authorization header".to_string()))?;

    let token = auth
        .strip_prefix("Bearer ")
        .ok_or_else(|| BrowserError::Unauthorized("expected Bearer token".to_string()))?;

    if !constant_time_eq(token.as_bytes(), expected.as_bytes()) {
        return Err(BrowserError::Unauthorized("invalid admin token".to_string()));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn admin_secrets_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminSecretReq>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error(&state, e);
    }

    match req {
        AdminSecretReq::Put {
            handle,
            kind,
            value,
            allowed_origins,
            ttl_secs,
            ephemeral,
        } => {
            let expires_at = ttl_secs.map(|s| Utc::now() + Duration::seconds(s));
            match state.secrets.put_secret(
                handle,
                kind,
                value,
                allowed_origins,
                expires_at,
                ephemeral,
            ) {
                Ok(meta) => scrubbed_json(&state, StatusCode::OK, &json!({ "secret": meta })),
                Err(e) => scrubbed_error(&state, e),
            }
        }
        AdminSecretReq::Delete { handle } => match state.secrets.delete_secret(&handle) {
            Ok(deleted) => scrubbed_json(&state, StatusCode::OK, &json!({ "deleted": deleted })),
            Err(e) => scrubbed_error(&state, e),
        },
    }
}

// ============================================================================
// MCP JSON-RPC 2.0 Server (HTTP `/mcp` + `--mcp-stdio`)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

async fn mcp_http_handler(
    State(state): State<AppState>,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    match handle_mcp_request(&state, req).await {
        Some(resp) => scrubbed_json(&state, StatusCode::OK, &resp),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

pub async fn run_mcp_stdio(state: AppState) -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => handle_mcp_request(&state, req).await,
            Err(e) => Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32700,
                    message: format!("parse error: {e}"),
                }),
            }),
        };

        if let Some(r) = resp {
            let mut val = serde_json::to_value(&r)?;
            state.secrets.scrub_json(&mut val);
            let encoded = serde_json::to_string(&val)?;
            stdout.write_all(encoded.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    Ok(())
}

pub async fn handle_mcp_request(
    state: &AppState,
    req: JsonRpcRequest,
) -> Option<JsonRpcResponse> {
    // Notifications have no id
    if req.method == "notifications/initialized" && req.id.is_none() {
        return None;
    }
    let id = req.id.clone().unwrap_or(Value::Null);

    if req.jsonrpc != "2.0" {
        return Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32600,
                message: "invalid jsonrpc version; expected '2.0'".to_string(),
            }),
        });
    }

    let outcome: std::result::Result<Value, JsonRpcError> = match req.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "browserd",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => handle_mcp_tool_call(state, &req.params).await,
        other => Err(JsonRpcError {
            code: -32601,
            message: format!("method not found: {other}"),
        }),
    };

    match outcome {
        Ok(mut val) => {
            state.secrets.scrub_json(&mut val);
            Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(val),
                error: None,
            })
        }
        Err(mut err) => {
            err.message = state.secrets.scrub_str(&err.message);
            Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(err),
            })
        }
    }
}

async fn handle_mcp_tool_call(
    state: &AppState,
    params: &Value,
) -> std::result::Result<Value, JsonRpcError> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing tool 'name'".to_string(),
        })?;
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

    if !matches!(
        name,
        "session_create"
            | "session_close"
            | "navigate"
            | "snapshot"
            | "click"
            | "fill"
            | "fill_secret"
            | "submit"
            | "secret_list"
    ) {
        return Err(JsonRpcError {
            code: -32602,
            message: format!("unknown tool: {name}"),
        });
    }

    match dispatch_mcp_tool(state, name, &args).await {
        Ok(mut val) => {
            state.secrets.scrub_json(&mut val);
            let text = serde_json::to_string_pretty(&val).unwrap_or_default();
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": val,
                "isError": false
            }))
        }
        Err(e) => {
            let msg = state.secrets.scrub_str(&e.to_string());
            Ok(json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true
            }))
        }
    }
}

async fn dispatch_mcp_tool(state: &AppState, name: &str, args: &Value) -> Result<Value> {
    match name {
        "session_create" => {
            let sid = state.create_session().await;
            Ok(json!({ "session_id": sid }))
        }
        "session_close" => {
            let sid = req_str(args, "session_id")?;
            state.close_session(sid).await?;
            Ok(json!({ "ok": true }))
        }
        "navigate" => {
            let sid = req_str(args, "session_id")?;
            let url = req_str(args, "url")?;
            let sess = state.get_session(sid).await?;
            let mut guard = sess.lock().await;
            let snap = guard.navigate(url).await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "snapshot" => {
            let sid = req_str(args, "session_id")?;
            let sess = state.get_session(sid).await?;
            let guard = sess.lock().await;
            let snap = guard.snapshot().await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "click" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = req_str(args, "ref")?;
            let sess = state.get_session(sid).await?;
            let mut guard = sess.lock().await;
            let snap = guard.click(ref_id).await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "fill" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = req_str(args, "ref")?;
            let value = req_str(args, "value")?;
            let sess = state.get_session(sid).await?;
            let mut guard = sess.lock().await;
            guard.fill(ref_id, value).await?;
            Ok(json!({ "ok": true }))
        }
        "fill_secret" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = req_str(args, "ref")?;
            let secret_handle = req_str(args, "secret_handle")?;
            let sess = state.get_session(sid).await?;
            let mut guard = sess.lock().await;
            guard
                .fill_secret(ref_id, secret_handle, &state.secrets)
                .await?;
            Ok(json!({ "ok": true }))
        }
        "submit" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = args.get("ref").and_then(|v| v.as_str());
            let sess = state.get_session(sid).await?;
            let mut guard = sess.lock().await;
            let snap = guard.submit(ref_id).await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "secret_list" => {
            let list = state.secrets.list_metadata();
            Ok(json!({ "secrets": list }))
        }
        _ => unreachable!(),
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| BrowserError::InvalidAction {
            ref_id: key.to_string(),
            reason: format!("missing required string argument '{key}'"),
        })
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "session_create",
            "description": "Create a new isolated browserd session with its own cookie jar and state.",
            "inputSchema": { "type": "object", "properties": {}, "required": [] }
        },
        {
            "name": "session_close",
            "description": "Close an existing browserd session and clear its state.",
            "inputSchema": {
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }
        },
        {
            "name": "navigate",
            "description": "Navigate to a URL and return the compact semantic DOM snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "url": { "type": "string" }
                },
                "required": ["session_id", "url"]
            }
        },
        {
            "name": "snapshot",
            "description": "Return the current page's compact semantic DOM snapshot (never exposes password or secret values).",
            "inputSchema": {
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }
        },
        {
            "name": "click",
            "description": "Click an interactive element by ref (follows links or submits form buttons).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" }
                },
                "required": ["session_id", "ref"]
            }
        },
        {
            "name": "fill",
            "description": "Fill a non-secret input/textarea/select field by ref.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" },
                    "value": { "type": "string" }
                },
                "required": ["session_id", "ref", "value"]
            }
        },
        {
            "name": "fill_secret",
            "description": "Inject an origin-bound password or live TOTP code by handle directly into an input without exposing the value to the LLM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" },
                    "secret_handle": { "type": "string" }
                },
                "required": ["session_id", "ref", "secret_handle"]
            }
        },
        {
            "name": "submit",
            "description": "Submit the form associated with ref (or the first form on the page if ref is omitted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "secret_list",
            "description": "List available secret handles, kinds, allowed_origins, and expiries (never returns plaintext values).",
            "inputSchema": { "type": "object", "properties": {}, "required": [] }
        }
    ])
}
