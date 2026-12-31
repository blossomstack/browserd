use std::collections::{HashMap, HashSet};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use browserd::auth::constant_time_eq;

#[derive(Debug, Parser)]
#[command(
    name = "browserd-chromium-launcher",
    version,
    about = "On-demand headed Chromium (Xvfb) sidecar launcher for browserd"
)]
struct Cli {
    /// Address to bind the sidecar HTTP + CDP WebSocket proxy server
    #[arg(long, env = "LAUNCHER_BIND", default_value = "0.0.0.0:9223")]
    bind: String,

    /// Maximum concurrent Chromium + Xvfb sessions
    #[arg(long, env = "LAUNCHER_MAX_SESSIONS", default_value_t = 2)]
    max_sessions: usize,

    /// Default idle timeout in seconds before reaping an inactive session
    #[arg(long, env = "LAUNCHER_IDLE_TIMEOUT_SECS", default_value_t = 300)]
    idle_timeout_secs: u64,

    /// Chromium binary path or name
    #[arg(long, env = "CHROMIUM_BIN", default_value = "chromium")]
    chromium_bin: String,

    /// Xvfb binary path or name
    #[arg(long, env = "XVFB_BIN", default_value = "Xvfb")]
    xvfb_bin: String,

    /// Default browser viewport width
    #[arg(long, env = "LAUNCHER_VIEWPORT_WIDTH", default_value_t = 1440)]
    viewport_width: u32,

    /// Default browser viewport height
    #[arg(long, env = "LAUNCHER_VIEWPORT_HEIGHT", default_value_t = 900)]
    viewport_height: u32,

    /// Optional default desktop User-Agent override
    #[arg(long, env = "LAUNCHER_USER_AGENT")]
    user_agent: Option<String>,

    /// Optional shared bearer token required on /sessions and /cdp/* (never logged)
    #[arg(long, env = "LAUNCHER_TOKEN")]
    token: Option<String>,

    /// Pass --no-sandbox to Chromium (required in unprivileged Docker containers without SYS_ADMIN)
    #[arg(long, env = "LAUNCHER_NO_SANDBOX", default_value_t = true, action = clap::ArgAction::Set)]
    no_sandbox: bool,

    /// Startup wait timeout in milliseconds for Chromium CDP readiness
    #[arg(long, env = "LAUNCHER_STARTUP_TIMEOUT_MS", default_value_t = 15000)]
    startup_timeout_ms: u64,

    /// Base directory for temporary per-session --user-data-dir profiles
    #[arg(long, env = "LAUNCHER_TEMP_DIR")]
    temp_dir: Option<PathBuf>,

    /// Allow running without LAUNCHER_TOKEN on a non-loopback bind (NOT recommended:
    /// anyone on the network could drive Chromium sessions holding decrypted profile cookies)
    #[arg(long, env = "LAUNCHER_ALLOW_UNAUTHENTICATED", default_value_t = false, action = clap::ArgAction::Set)]
    allow_unauthenticated: bool,
}

/// Refuse to expose the unauthenticated launcher beyond loopback unless explicitly allowed.
fn check_bind_auth(bind: &str, has_token: bool, allow_unauthenticated: bool) -> Result<(), String> {
    if has_token || allow_unauthenticated {
        return Ok(());
    }
    let loopback = bind
        .parse::<std::net::SocketAddr>()
        .map(|a| a.ip().is_loopback())
        .unwrap_or_else(|_| bind.starts_with("localhost:"));
    if loopback {
        Ok(())
    } else {
        Err(format!(
            "refusing to listen on non-loopback {bind} without LAUNCHER_TOKEN \
             (set LAUNCHER_TOKEN, or LAUNCHER_ALLOW_UNAUTHENTICATED=true to override)"
        ))
    }
}

struct ManagedChromiumSession {
    id: String,
    display: u32,
    upstream_ws_url: String,
    user_data_dir: PathBuf,
    chromium: Child,
    xvfb: Child,
    last_activity: Arc<Mutex<Instant>>,
    idle_timeout: Duration,
}

impl ManagedChromiumSession {
    async fn shutdown(mut self) {
        kill_child_process_group(&mut self.chromium).await;
        kill_child_process_group(&mut self.xvfb).await;
        if let Err(e) = tokio::fs::remove_dir_all(&self.user_data_dir).await {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    session_id = %self.id,
                    path = %self.user_data_dir.display(),
                    "failed to remove temp user-data-dir: {e}"
                );
            }
        }
        tracing::info!(
            session_id = %self.id,
            xvfb_display = self.display,
            "destroyed Chromium + Xvfb session"
        );
    }
}

struct LauncherInner {
    sessions: HashMap<String, ManagedChromiumSession>,
    pending_slots: usize,
    used_displays: HashSet<u32>,
}

#[derive(Clone)]
struct LauncherState {
    inner: Arc<Mutex<LauncherInner>>,
    http: reqwest::Client,
    max_sessions: usize,
    default_idle_timeout_secs: u64,
    chromium_bin: String,
    xvfb_bin: String,
    default_viewport_width: u32,
    default_viewport_height: u32,
    default_user_agent: Option<String>,
    token: Option<String>,
    no_sandbox: bool,
    startup_timeout_ms: u64,
    temp_dir: PathBuf,
}

impl LauncherState {
    fn from_cli(cli: &Cli) -> Self {
        let token = cli
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        let default_user_agent = cli
            .user_agent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let temp_dir = cli.temp_dir.clone().unwrap_or_else(std::env::temp_dir);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            inner: Arc::new(Mutex::new(LauncherInner {
                sessions: HashMap::new(),
                pending_slots: 0,
                used_displays: HashSet::new(),
            })),
            http,
            max_sessions: cli.max_sessions,
            default_idle_timeout_secs: cli.idle_timeout_secs,
            chromium_bin: cli.chromium_bin.clone(),
            xvfb_bin: cli.xvfb_bin.clone(),
            default_viewport_width: cli.viewport_width,
            default_viewport_height: cli.viewport_height,
            default_user_agent,
            token,
            no_sandbox: cli.no_sandbox,
            startup_timeout_ms: cli.startup_timeout_ms,
            temp_dir,
        }
    }

    fn verify_auth(&self, headers: &HeaderMap) -> Result<(), Response> {
        let Some(ref expected) = self.token else {
            return Ok(());
        };
        let raw = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let presented = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))
            .map(str::trim)
            .unwrap_or("");
        if presented.is_empty() || !constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response());
        }
        Ok(())
    }

    async fn reap_idle_sessions(&self) -> usize {
        let mut to_reap = Vec::new();
        {
            let mut inner = self.inner.lock().await;
            let mut expired_ids = Vec::new();
            for (id, sess) in inner.sessions.iter_mut() {
                let elapsed = sess.last_activity.lock().await.elapsed();
                let crashed = matches!(sess.chromium.try_wait(), Ok(Some(_)))
                    || matches!(sess.xvfb.try_wait(), Ok(Some(_)));
                if crashed {
                    tracing::warn!(session_id = %id, "Chromium or Xvfb exited; reaping session");
                }
                if crashed || elapsed >= sess.idle_timeout {
                    expired_ids.push(id.clone());
                }
            }
            for id in expired_ids {
                if let Some(sess) = inner.sessions.remove(&id) {
                    inner.used_displays.remove(&sess.display);
                    to_reap.push(sess);
                }
            }
        }
        let count = to_reap.len();
        for sess in to_reap {
            sess.shutdown().await;
        }
        count
    }

    async fn shutdown_all(&self) {
        let all: Vec<ManagedChromiumSession> = {
            let mut inner = self.inner.lock().await;
            inner.used_displays.clear();
            inner.sessions.drain().map(|(_, s)| s).collect()
        };
        for sess in all {
            sess.shutdown().await;
        }
    }
}

fn build_router(state: LauncherState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route(
            "/sessions",
            post(create_session_handler).get(list_sessions_handler),
        )
        .route("/sessions/{id}", delete(delete_session_handler))
        .route("/cdp/{id}", get(cdp_proxy_handler))
        .with_state(state)
}

async fn health_handler(State(state): State<LauncherState>) -> Response {
    let inner = state.inner.lock().await;
    let active = inner.sessions.len() + inner.pending_slots;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "service": "browserd-chromium-launcher",
            "active_sessions": active,
            "max_sessions": state.max_sessions,
        })),
    )
        .into_response()
}

async fn list_sessions_handler(State(state): State<LauncherState>, headers: HeaderMap) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }
    let ids: Vec<String> = state.inner.lock().await.sessions.keys().cloned().collect();
    (StatusCode::OK, Json(json!({ "ids": ids }))).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct CreateSessionReq {
    #[serde(default)]
    viewport_width: Option<u32>,
    #[serde(default)]
    viewport_height: Option<u32>,
    #[serde(default)]
    user_agent: Option<String>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
}

async fn create_session_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    req: Option<Json<CreateSessionReq>>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }

    let opts = req.map(|Json(r)| r).unwrap_or_default();
    let width = opts
        .viewport_width
        .unwrap_or(state.default_viewport_width)
        .clamp(320, 3840);
    let height = opts
        .viewport_height
        .unwrap_or(state.default_viewport_height)
        .clamp(240, 2160);
    let idle_secs = opts
        .idle_timeout_secs
        .unwrap_or(state.default_idle_timeout_secs)
        .clamp(10, 86_400);
    let user_agent = opts
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| state.default_user_agent.clone());

    // Atomically reserve a session slot and a free Xvfb display number
    let display_num = {
        let mut inner = state.inner.lock().await;
        let current = inner.sessions.len() + inner.pending_slots;
        if current >= state.max_sessions {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": format!("max_sessions cap reached ({current}/{})", state.max_sessions)
                })),
            )
                .into_response();
        }
        let Some(disp) = pick_free_display(&inner.used_displays) else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "no free Xvfb display available" })),
            )
                .into_response();
        };
        inner.pending_slots += 1;
        inner.used_displays.insert(disp);
        disp
    };

    let session_id = Uuid::new_v4().to_string();
    let spawn_result = spawn_xvfb_and_chromium(
        &state,
        &session_id,
        display_num,
        width,
        height,
        user_agent.as_deref(),
        Duration::from_secs(idle_secs),
    )
    .await;

    match spawn_result {
        Ok(session) => {
            {
                let mut inner = state.inner.lock().await;
                inner.pending_slots = inner.pending_slots.saturating_sub(1);
                inner.sessions.insert(session_id.clone(), session);
            }
            let ws_path = format!("/cdp/{session_id}");
            tracing::info!(
                session_id = %session_id,
                xvfb_display = display_num,
                width = width,
                height = height,
                "spawned headed Chromium + Xvfb session"
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "id": session_id,
                    "ws_path": ws_path,
                })),
            )
                .into_response()
        }
        Err(msg) => {
            {
                let mut inner = state.inner.lock().await;
                inner.pending_slots = inner.pending_slots.saturating_sub(1);
                inner.used_displays.remove(&display_num);
            }
            tracing::error!(
                session_id = %session_id,
                xvfb_display = display_num,
                "spawn failed: {msg}"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": msg })),
            )
                .into_response()
        }
    }
}

async fn delete_session_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }

    let removed = {
        let mut inner = state.inner.lock().await;
        let sess = inner.sessions.remove(&id);
        if let Some(ref s) = sess {
            inner.used_displays.remove(&s.display);
        }
        sess
    };

    match removed {
        Some(sess) => {
            sess.shutdown().await;
            (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("session not found: {id}") })),
        )
            .into_response(),
    }
}

async fn cdp_proxy_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }

    let lookup = {
        let inner = state.inner.lock().await;
        inner
            .sessions
            .get(&id)
            .map(|s| (s.upstream_ws_url.clone(), Arc::clone(&s.last_activity)))
    };

    let Some((upstream_ws_url, last_activity)) = lookup else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("session not found: {id}") })),
        )
            .into_response();
    };

    *last_activity.lock().await = Instant::now();
    ws.on_upgrade(move |client_ws| proxy_cdp_ws(client_ws, upstream_ws_url, last_activity, id))
}

async fn proxy_cdp_ws(
    client_ws: WebSocket,
    upstream_ws_url: String,
    last_activity: Arc<Mutex<Instant>>,
    session_id: String,
) {
    let upstream = match connect_async(&upstream_ws_url).await {
        Ok((stream, _)) => stream,
        Err(e) => {
            tracing::warn!(session_id = %session_id, "failed to connect upstream CDP WS: {e}");
            return;
        }
    };

    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut up_tx, mut up_rx) = upstream.split();

    let act_c2u = Arc::clone(&last_activity);
    let c2u = async move {
        while let Some(Ok(msg)) = client_rx.next().await {
            *act_c2u.lock().await = Instant::now();
            let converted = match msg {
                AxumWsMsg::Text(t) => TungMsg::Text(t.as_str().into()),
                AxumWsMsg::Binary(b) => TungMsg::Binary(b),
                AxumWsMsg::Ping(p) => TungMsg::Ping(p),
                AxumWsMsg::Pong(p) => TungMsg::Pong(p),
                AxumWsMsg::Close(_) => {
                    let _ = up_tx.close().await;
                    break;
                }
            };
            if up_tx.send(converted).await.is_err() {
                break;
            }
        }
    };

    // Only browserd-issued commands count as activity: a page that keeps emitting
    // CDP events (polling, websockets) must not keep Chromium alive forever.
    let u2c = async move {
        while let Some(Ok(msg)) = up_rx.next().await {
            let converted = match msg {
                TungMsg::Text(t) => AxumWsMsg::Text(t.as_str().into()),
                TungMsg::Binary(b) => AxumWsMsg::Binary(b),
                TungMsg::Ping(p) => AxumWsMsg::Ping(p),
                TungMsg::Pong(p) => AxumWsMsg::Pong(p),
                TungMsg::Close(_) => {
                    let _ = client_tx.close().await;
                    break;
                }
                TungMsg::Frame(_) => continue,
            };
            if client_tx.send(converted).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = c2u => {},
        _ = u2c => {},
    }
}

fn pick_free_display(used: &HashSet<u32>) -> Option<u32> {
    for n in 99..1000 {
        if used.contains(&n) {
            continue;
        }
        let lock_file = format!("/tmp/.X{n}-lock");
        if !Path::new(&lock_file).exists() {
            return Some(n);
        }
    }
    None
}

fn pick_ephemeral_port() -> Result<u16, String> {
    let listener = StdTcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to bind ephemeral CDP port: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("failed to read local_addr: {e}"))
}

async fn spawn_xvfb_and_chromium(
    state: &LauncherState,
    session_id: &str,
    display: u32,
    width: u32,
    height: u32,
    user_agent: Option<&str>,
    idle_timeout: Duration,
) -> Result<ManagedChromiumSession, String> {
    let cdp_port = pick_ephemeral_port()?;
    let user_data_dir = state
        .temp_dir
        .join(format!("browserd-chromium-{session_id}"));
    tokio::fs::create_dir_all(&user_data_dir)
        .await
        .map_err(|e| format!("failed to create temp user-data-dir: {e}"))?;

    let display_arg = format!(":{display}");
    let screen_spec = format!("{width}x{height}x24");

    let mut xvfb_cmd = Command::new(&state.xvfb_bin);
    xvfb_cmd
        .args([
            &display_arg,
            "-screen",
            "0",
            &screen_spec,
            "-nolisten",
            "tcp",
            "-ac",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    xvfb_cmd.process_group(0);

    let mut xvfb = match xvfb_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&user_data_dir).await;
            return Err(format!("failed to spawn Xvfb ('{}'): {e}", state.xvfb_bin));
        }
    };

    // Wait briefly for Xvfb socket to appear
    let x11_socket = format!("/tmp/.X11-unix/X{display}");
    let xvfb_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if Path::new(&x11_socket).exists() {
            break;
        }
        if let Ok(Some(status)) = xvfb.try_wait() {
            let _ = tokio::fs::remove_dir_all(&user_data_dir).await;
            return Err(format!("Xvfb exited immediately with status {status}"));
        }
        if Instant::now() >= xvfb_deadline {
            kill_child_process_group(&mut xvfb).await;
            let _ = tokio::fs::remove_dir_all(&user_data_dir).await;
            return Err(format!("Xvfb display :{display} did not become ready"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut chrome_cmd = Command::new(&state.chromium_bin);
    chrome_cmd
        .env("DISPLAY", &display_arg)
        .args([
            "--disable-blink-features=AutomationControlled",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-sync",
            "--metrics-recording-only",
            "--password-store=basic",
            "--use-mock-keychain",
            "--remote-debugging-address=127.0.0.1",
        ])
        .arg(format!("--window-size={width},{height}"))
        .arg(format!("--user-data-dir={}", user_data_dir.display()))
        .arg(format!("--remote-debugging-port={cdp_port}"));

    if state.no_sandbox {
        chrome_cmd.arg("--no-sandbox");
    }
    if let Some(ua) = user_agent {
        chrome_cmd.arg(format!("--user-agent={ua}"));
    }
    chrome_cmd
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    chrome_cmd.process_group(0);

    let mut chromium = match chrome_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            kill_child_process_group(&mut xvfb).await;
            let _ = tokio::fs::remove_dir_all(&user_data_dir).await;
            return Err(format!(
                "failed to spawn Chromium ('{}'): {e}",
                state.chromium_bin
            ));
        }
    };

    // Poll http://127.0.0.1:{cdp_port}/json/version until webSocketDebuggerUrl is ready
    let version_url = format!("http://127.0.0.1:{cdp_port}/json/version");
    let deadline = Instant::now() + Duration::from_millis(state.startup_timeout_ms);
    let mut upstream_ws_url: Option<String> = None;

    while Instant::now() < deadline {
        if let Ok(Some(status)) = chromium.try_wait() {
            kill_child_process_group(&mut xvfb).await;
            let _ = tokio::fs::remove_dir_all(&user_data_dir).await;
            return Err(format!("Chromium exited early with status {status}"));
        }
        if let Ok(resp) = state.http.get(&version_url).send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(ws) = val.get("webSocketDebuggerUrl").and_then(|v| v.as_str()) {
                        upstream_ws_url = Some(ws.to_string());
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let Some(upstream_ws_url) = upstream_ws_url else {
        kill_child_process_group(&mut chromium).await;
        kill_child_process_group(&mut xvfb).await;
        let _ = tokio::fs::remove_dir_all(&user_data_dir).await;
        return Err(format!(
            "Chromium CDP did not become ready on port {cdp_port} within {} ms",
            state.startup_timeout_ms
        ));
    };

    Ok(ManagedChromiumSession {
        id: session_id.to_string(),
        display,
        upstream_ws_url,
        user_data_dir,
        chromium,
        xvfb,
        last_activity: Arc::new(Mutex::new(Instant::now())),
        idle_timeout,
    })
}

async fn kill_child_process_group(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let pgid = -(pid as libc::pid_t);
        unsafe {
            libc::kill(pgid, libc::SIGTERM);
        }
        let exited = tokio::time::timeout(Duration::from_millis(1500), child.wait()).await;
        if exited.is_ok() {
            return;
        }
        unsafe {
            libc::kill(pgid, libc::SIGKILL);
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        return;
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("browserd_chromium_launcher=info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let state = LauncherState::from_cli(&cli);
    check_bind_auth(&cli.bind, state.token.is_some(), cli.allow_unauthenticated)
        .map_err(anyhow::Error::msg)?;
    if state.token.is_none() {
        tracing::warn!("LAUNCHER_TOKEN is unset: /sessions and /cdp/* are unauthenticated");
    }

    // Periodic idle reaper
    let reaper_state = state.clone();
    let reaper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            reaper_state.reap_idle_sessions().await;
        }
    });

    let app = build_router(state.clone());
    let listener = TcpListener::bind(&cli.bind).await?;
    tracing::info!(
        bind = %cli.bind,
        max_sessions = cli.max_sessions,
        idle_timeout_secs = cli.idle_timeout_secs,
        auth_enabled = state.token.is_some(),
        "browserd-chromium-launcher listening (0 Chromium/Xvfb running at idle)"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    reaper.abort();
    state.shutdown_all().await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn test_state(max_sessions: usize, token: Option<&str>) -> LauncherState {
        let cli = Cli {
            bind: "127.0.0.1:0".to_string(),
            max_sessions,
            idle_timeout_secs: 60,
            chromium_bin: "nonexistent-chromium-bin".to_string(),
            xvfb_bin: "nonexistent-xvfb-bin".to_string(),
            viewport_width: 1440,
            viewport_height: 900,
            user_agent: None,
            token: token.map(str::to_string),
            no_sandbox: true,
            startup_timeout_ms: 1000,
            temp_dir: None,
            allow_unauthenticated: false,
        };
        LauncherState::from_cli(&cli)
    }

    #[tokio::test]
    async fn health_endpoint_reports_idle_capacity_without_auth() {
        let app = build_router(test_state(2, Some("secret-launcher-tok")));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["active_sessions"], 0);
        assert_eq!(body["max_sessions"], 2);
    }

    #[tokio::test]
    async fn bearer_token_required_when_configured() {
        let app = build_router(test_state(2, Some("secret-launcher-tok")));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let resp_bad = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/sessions/does-not-exist")
                    .header(header::AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn non_loopback_bind_requires_token_unless_overridden() {
        assert!(check_bind_auth("0.0.0.0:9223", false, false).is_err());
        assert!(check_bind_auth("0.0.0.0:9223", true, false).is_ok());
        assert!(check_bind_auth("0.0.0.0:9223", false, true).is_ok());
        assert!(check_bind_auth("127.0.0.1:9223", false, false).is_ok());
        assert!(check_bind_auth("[::1]:9223", false, false).is_ok());
    }

    #[tokio::test]
    async fn list_sessions_requires_auth_and_starts_empty() {
        let app = build_router(test_state(2, Some("tok")));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/sessions")
                    .header(header::AUTHORIZATION, "Bearer tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["ids"], json!([]));
    }

    #[tokio::test]
    async fn max_sessions_zero_returns_429() {
        let app = build_router(test_state(0, None));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}
