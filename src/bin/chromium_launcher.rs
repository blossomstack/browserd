use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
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
use serde_json::json;
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use browserd::auth::constant_time_eq;

/// Prefix of per-session temp `--user-data-dir` directories (swept at startup).
const USER_DATA_DIR_PREFIX: &str = "browserd-chromium-";
/// Max time to wait for the Xvfb display socket to appear.
const XVFB_READY_TIMEOUT: Duration = Duration::from_secs(5);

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

    /// Reap sessions that no client attached to (via /cdp/{id}) within this many seconds,
    /// e.g. when the creating request was cancelled or timed out
    #[arg(long, env = "LAUNCHER_UNCLAIMED_TIMEOUT_SECS", default_value_t = 60)]
    unclaimed_timeout_secs: u64,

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

/// Owns a child spawned as its own process-group leader. Dropping it SIGKILLs the
/// whole group (Chromium zygote/GPU/renderers, not just the leader), so every exit
/// path — including a cancelled future — tears the tree down.
struct ProcessGroupGuard {
    child: Option<Child>,
    /// Captured at spawn: tokio's `Child::id()` returns `None` once the leader has been
    /// reaped (e.g. by `try_wait`), but its process group may still have members.
    /// The PGID stays reserved while any member lives, so signalling it is safe.
    pgid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(child: Child) -> Self {
        let pgid = child.id();
        Self {
            child: Some(child),
            pgid,
        }
    }

    fn has_exited(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(Some(_))),
            None => true,
        }
    }

    fn signal_group(pid: Option<u32>, sig: i32) {
        #[cfg(unix)]
        if let Some(pid) = pid {
            // SAFETY: plain kill(2) on a process group we created via process_group(0).
            unsafe {
                libc::kill(-(pid as libc::pid_t), sig);
            }
        }
        #[cfg(not(unix))]
        let _ = (pid, sig);
    }

    /// Graceful SIGTERM -> wait -> SIGKILL of the whole process group.
    async fn shutdown(&mut self) {
        let pid = self.pgid;
        let Some(mut child) = self.child.take() else {
            Self::signal_group(pid, libc_sigkill());
            return;
        };
        #[cfg(unix)]
        Self::signal_group(pid, libc::SIGTERM);
        #[cfg(not(unix))]
        let _ = child.start_kill();
        if tokio::time::timeout(Duration::from_millis(1500), child.wait())
            .await
            .is_err()
        {
            #[cfg(unix)]
            Self::signal_group(pid, libc::SIGKILL);
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        // Also catch grandchildren left behind if the leader exited first.
        #[cfg(unix)]
        Self::signal_group(pid, libc::SIGKILL);
        // Done: don't signal this (possibly soon reused) PGID again on drop.
        self.pgid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        Self::signal_group(self.pgid, libc_sigkill());
        if let Some(mut child) = self.child.take() {
            // Dropped tokio children are reaped by tokio's orphan queue.
            let _ = child.start_kill();
        }
    }
}

#[cfg(unix)]
fn libc_sigkill() -> i32 {
    libc::SIGKILL
}

#[cfg(not(unix))]
fn libc_sigkill() -> i32 {
    9
}

/// Removes a per-session temp directory (Chromium's on-disk cookie store) on drop.
struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or_else(|| Path::new(""))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            if let Err(e) = std::fs::remove_dir_all(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(path = %path.display(), "failed to remove temp user-data-dir: {e}");
                }
            }
        }
    }
}

struct ManagedChromiumSession {
    id: String,
    display: u32,
    upstream_ws_url: String,
    // Field order matters for drop: kill Chromium before Xvfb, then remove the dir.
    chromium: ProcessGroupGuard,
    xvfb: ProcessGroupGuard,
    #[allow(dead_code)] // held only for its Drop (removes the dir)
    user_data_dir: TempDirGuard,
    last_activity: Arc<Mutex<Instant>>,
    idle_timeout: Duration,
    created: Instant,
    /// Set once a client attaches via `/cdp/{id}`.
    claimed: Arc<AtomicBool>,
}

impl ManagedChromiumSession {
    async fn shutdown(mut self) {
        self.chromium.shutdown().await;
        self.xvfb.shutdown().await;
        tracing::info!(
            session_id = %self.id,
            xvfb_display = self.display,
            "destroyed Chromium + Xvfb session"
        );
        // TempDirGuard removes the user-data-dir on drop.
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
    max_sessions: usize,
    default_idle_timeout_secs: u64,
    unclaimed_timeout: Duration,
    chromium_bin: String,
    xvfb_bin: String,
    default_viewport_width: u32,
    default_viewport_height: u32,
    default_user_agent: Option<String>,
    token: Option<String>,
    no_sandbox: bool,
    startup_timeout_ms: u64,
    temp_dir: PathBuf,
    /// Root holding X11 lock files and the `.X11-unix` socket dir (always `/tmp` for Xvfb;
    /// overridable in tests).
    x_tmp_dir: PathBuf,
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
        Self {
            inner: Arc::new(Mutex::new(LauncherInner {
                sessions: HashMap::new(),
                pending_slots: 0,
                used_displays: HashSet::new(),
            })),
            max_sessions: cli.max_sessions,
            default_idle_timeout_secs: cli.idle_timeout_secs,
            unclaimed_timeout: Duration::from_secs(cli.unclaimed_timeout_secs),
            chromium_bin: cli.chromium_bin.clone(),
            xvfb_bin: cli.xvfb_bin.clone(),
            default_viewport_width: cli.viewport_width,
            default_viewport_height: cli.viewport_height,
            default_user_agent,
            token,
            no_sandbox: cli.no_sandbox,
            startup_timeout_ms: cli.startup_timeout_ms,
            temp_dir,
            x_tmp_dir: PathBuf::from("/tmp"),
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

    /// Reap sessions that are idle, never claimed by a client, or whose Chromium/Xvfb died.
    async fn reap_idle_sessions(&self) -> usize {
        let mut to_reap = Vec::new();
        {
            let mut inner = self.inner.lock().await;
            let mut expired_ids = Vec::new();
            for (id, sess) in inner.sessions.iter_mut() {
                let elapsed = sess.last_activity.lock().await.elapsed();
                let crashed = sess.chromium.has_exited() || sess.xvfb.has_exited();
                let unclaimed = !sess.claimed.load(Ordering::SeqCst)
                    && sess.created.elapsed() >= self.unclaimed_timeout;
                if crashed {
                    tracing::warn!(session_id = %id, "Chromium or Xvfb exited; reaping session");
                } else if unclaimed {
                    tracing::info!(session_id = %id, "no client attached; reaping session");
                }
                if crashed || unclaimed || elapsed >= sess.idle_timeout {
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

/// Delete leftover per-session user-data-dirs (they hold Chromium's cookie DB) from a
/// previous crash/SIGKILL of the launcher.
fn sweep_stale_user_data_dirs(temp_dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(temp_dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(USER_DATA_DIR_PREFIX)
            && entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
            && std::fs::remove_dir_all(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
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

struct SpawnParams {
    session_id: String,
    display: u32,
    width: u32,
    height: u32,
    user_agent: Option<String>,
    idle_timeout: Duration,
}

/// Spawn and register a session, releasing the reserved slot/display on every path.
/// Runs as a detached task so it completes (or cleans up) even if the HTTP request
/// that started it is cancelled; an orphaned success is reaped as unclaimed.
async fn spawn_and_register(state: LauncherState, p: SpawnParams) -> Result<(), String> {
    let result = spawn_xvfb_and_chromium(&state, &p).await;
    let mut inner = state.inner.lock().await;
    inner.pending_slots = inner.pending_slots.saturating_sub(1);
    match result {
        Ok(session) => {
            inner.sessions.insert(p.session_id.clone(), session);
            Ok(())
        }
        Err(msg) => {
            inner.used_displays.remove(&p.display);
            Err(msg)
        }
    }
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
        let Some(disp) = pick_free_display(&state.x_tmp_dir, &inner.used_displays) else {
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
    let params = SpawnParams {
        session_id: session_id.clone(),
        display: display_num,
        width,
        height,
        user_agent,
        idle_timeout: Duration::from_secs(idle_secs),
    };
    let task = tokio::spawn(spawn_and_register(state.clone(), params));

    match task.await {
        Ok(Ok(())) => {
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
                    "ws_path": format!("/cdp/{session_id}"),
                })),
            )
                .into_response()
        }
        Ok(Err(msg)) => {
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
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("spawn task failed: {e}") })),
        )
            .into_response(),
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
            // Detached so a cancelled DELETE still finishes the teardown.
            let _ = tokio::spawn(sess.shutdown()).await;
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
        inner.sessions.get(&id).map(|s| {
            s.claimed.store(true, Ordering::SeqCst);
            (s.upstream_ws_url.clone(), Arc::clone(&s.last_activity))
        })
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

fn pick_free_display(x_tmp_dir: &Path, used: &HashSet<u32>) -> Option<u32> {
    (99..1000).find(|n| !used.contains(n) && !x_tmp_dir.join(format!(".X{n}-lock")).exists())
}

/// Read Chromium's `DevToolsActivePort` file (`<port>\n<ws path>`), written once the
/// DevTools server is listening. Avoids a bind-then-release ephemeral port race.
fn read_devtools_active_port(user_data_dir: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(user_data_dir.join("DevToolsActivePort")).ok()?;
    let mut lines = raw.lines();
    let port: u16 = lines.next()?.trim().parse().ok()?;
    let path = lines.next()?.trim();
    if port == 0 || !path.starts_with('/') {
        return None;
    }
    Some(format!("ws://127.0.0.1:{port}{path}"))
}

async fn spawn_xvfb_and_chromium(
    state: &LauncherState,
    p: &SpawnParams,
) -> Result<ManagedChromiumSession, String> {
    let user_data_dir = TempDirGuard {
        path: Some(
            state
                .temp_dir
                .join(format!("{USER_DATA_DIR_PREFIX}{}", p.session_id)),
        ),
    };
    tokio::fs::create_dir_all(user_data_dir.path())
        .await
        .map_err(|e| format!("failed to create temp user-data-dir: {e}"))?;

    let display = p.display;
    let display_arg = format!(":{display}");
    let screen_spec = format!("{}x{}x24", p.width, p.height);

    // pick_free_display saw no lock file, so any socket left at this path is stale
    // (from a SIGKILLed Xvfb) and would make the readiness check pass prematurely.
    let x11_socket = state
        .x_tmp_dir
        .join(".X11-unix")
        .join(format!("X{display}"));
    let _ = std::fs::remove_file(&x11_socket);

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
        .stderr(Stdio::null());
    #[cfg(unix)]
    xvfb_cmd.process_group(0);

    let mut xvfb = ProcessGroupGuard::new(
        xvfb_cmd
            .spawn()
            .map_err(|e| format!("failed to spawn Xvfb ('{}'): {e}", state.xvfb_bin))?,
    );

    let xvfb_deadline = Instant::now() + XVFB_READY_TIMEOUT;
    loop {
        if x11_socket.exists() {
            break;
        }
        if xvfb.has_exited() {
            return Err("Xvfb exited immediately".to_string());
        }
        if Instant::now() >= xvfb_deadline {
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
            "--disk-cache-size=33554432",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0",
        ])
        .arg(format!("--window-size={},{}", p.width, p.height))
        .arg(format!(
            "--user-data-dir={}",
            user_data_dir.path().display()
        ));

    if state.no_sandbox {
        chrome_cmd.arg("--no-sandbox");
    }
    if let Some(ref ua) = p.user_agent {
        chrome_cmd.arg(format!("--user-agent={ua}"));
    }
    chrome_cmd
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    chrome_cmd.process_group(0);

    let mut chromium = ProcessGroupGuard::new(
        chrome_cmd
            .spawn()
            .map_err(|e| format!("failed to spawn Chromium ('{}'): {e}", state.chromium_bin))?,
    );

    // Poll DevToolsActivePort until the CDP server is listening. On any early return
    // the guards SIGKILL both process groups and remove the user-data-dir.
    let deadline = Instant::now() + Duration::from_millis(state.startup_timeout_ms);
    let upstream_ws_url = loop {
        if chromium.has_exited() {
            return Err("Chromium exited early".to_string());
        }
        if let Some(ws) = read_devtools_active_port(user_data_dir.path()) {
            break ws;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Chromium CDP did not become ready within {} ms",
                state.startup_timeout_ms
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    Ok(ManagedChromiumSession {
        id: p.session_id.clone(),
        display,
        upstream_ws_url,
        chromium,
        xvfb,
        user_data_dir,
        last_activity: Arc::new(Mutex::new(Instant::now())),
        idle_timeout: p.idle_timeout,
        created: Instant::now(),
        claimed: Arc::new(AtomicBool::new(false)),
    })
}

/// Xvfb (non-root) needs a world-writable sticky `/tmp/.X11-unix`, e.g. on a fresh tmpfs.
fn ensure_x11_socket_dir(x_tmp_dir: &Path) {
    let dir = x_tmp_dir.join(".X11-unix");
    if std::fs::create_dir_all(&dir).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777));
        }
    }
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
    std::fs::create_dir_all(&state.temp_dir)?;
    let swept = sweep_stale_user_data_dirs(&state.temp_dir);
    if swept > 0 {
        tracing::warn!(
            count = swept,
            "removed stale Chromium user-data-dirs from a previous run"
        );
    }
    ensure_x11_socket_dir(&state.x_tmp_dir);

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
    use serde_json::Value;
    use tower::ServiceExt;

    fn test_state(max_sessions: usize, token: Option<&str>) -> LauncherState {
        let cli = Cli {
            bind: "127.0.0.1:0".to_string(),
            max_sessions,
            idle_timeout_secs: 60,
            unclaimed_timeout_secs: 60,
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

    /// Fake Xvfb + Chromium scripts. The fake Chromium forks a background child (like a
    /// zygote) and records both PIDs so tests can assert the whole group was killed.
    #[cfg(unix)]
    struct FakeBrowser {
        _root: tempfile::TempDir,
        state: LauncherState,
        pid_file: PathBuf,
    }

    #[cfg(unix)]
    fn fake_browser(chromium_ready: bool, startup_timeout_ms: u64) -> FakeBrowser {
        fake_browser_with(chromium_ready, false, startup_timeout_ms)
    }

    /// `leader_exits`: the fake Chromium's main process exits right after forking its
    /// child, leaving a live group member behind (like a surviving zygote).
    #[cfg(unix)]
    fn fake_browser_with(
        chromium_ready: bool,
        leader_exits: bool,
        startup_timeout_ms: u64,
    ) -> FakeBrowser {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let x_tmp = root.path().join("xtmp");
        std::fs::create_dir_all(x_tmp.join(".X11-unix")).unwrap();
        let temp_dir = root.path().join("profiles");
        std::fs::create_dir_all(&temp_dir).unwrap();
        let pid_file = root.path().join("pids");

        let xvfb = root.path().join("fake-xvfb");
        std::fs::write(
            &xvfb,
            format!(
                "#!/bin/sh\ntouch \"{}/X${{1#:}}\"\nexec sleep 300\n",
                x_tmp.join(".X11-unix").display()
            ),
        )
        .unwrap();
        let ready = if chromium_ready {
            r#"printf '9222\n/devtools/browser/fake\n' > "$d/DevToolsActivePort""#
        } else {
            ""
        };
        let chromium = root.path().join("fake-chromium");
        std::fs::write(
            &chromium,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in --user-data-dir=*) d=\"${{a#--user-data-dir=}}\";; esac; done\n\
                 echo $$ >> \"{pids}\"\nsleep 300 &\necho $! >> \"{pids}\"\n{ready}\n{tail}\n",
                pids = pid_file.display(),
                tail = if leader_exits { "exit 0" } else { "wait" }
            ),
        )
        .unwrap();
        for f in [&xvfb, &chromium] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut state = test_state(1, None);
        state.chromium_bin = chromium.display().to_string();
        state.xvfb_bin = xvfb.display().to_string();
        state.temp_dir = temp_dir;
        state.x_tmp_dir = x_tmp;
        state.startup_timeout_ms = startup_timeout_ms;
        state.unclaimed_timeout = Duration::ZERO;
        FakeBrowser {
            _root: root,
            state,
            pid_file,
        }
    }

    #[cfg(unix)]
    fn pid_alive(pid: i32) -> bool {
        // Zombies count as dead: they hold no resources beyond the PID entry.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok();
        if let Some(stat) = stat {
            return !stat.contains(") Z ");
        }
        // SAFETY: signal 0 only checks for existence.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    #[cfg(unix)]
    async fn wait_until<F: Fn() -> bool>(f: F) -> bool {
        for _ in 0..100 {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[cfg(unix)]
    async fn create_with_timeout(state: &LauncherState, ms: u64) -> Option<StatusCode> {
        let app = build_router(state.clone());
        let fut = app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/sessions")
                .body(Body::empty())
                .unwrap(),
        );
        tokio::time::timeout(Duration::from_millis(ms), fut)
            .await
            .ok()
            .map(|r| r.unwrap().status())
    }

    #[cfg(unix)]
    fn recorded_pids(f: &FakeBrowser) -> Vec<i32> {
        std::fs::read_to_string(&f.pid_file)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    #[cfg(unix)]
    async fn assert_fully_released(f: &FakeBrowser) {
        let st = f.state.clone();
        let released = wait_until(|| {
            st.inner
                .try_lock()
                .map(|i| {
                    i.pending_slots == 0 && i.sessions.is_empty() && i.used_displays.is_empty()
                })
                .unwrap_or(false)
        })
        .await;
        assert!(released, "slot/display not released");
        let pids = recorded_pids(f);
        assert_eq!(pids.len(), 2, "fake chromium should record leader + child");
        assert!(
            wait_until(|| pids.iter().all(|&p| !pid_alive(p))).await,
            "chromium process group survived: {pids:?}"
        );
        assert_eq!(
            std::fs::read_dir(&f.state.temp_dir).unwrap().count(),
            0,
            "temp user-data-dir left behind"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_create_that_fails_releases_slot_and_kills_group() {
        let f = fake_browser(false, 800);
        // Client gives up long before the launcher's startup timeout.
        assert_eq!(create_with_timeout(&f.state, 200).await, None);
        assert_fully_released(&f).await;
        // Capacity is back: a fresh create is attempted (and fails on readiness, not 429).
        assert_eq!(
            create_with_timeout(&f.state, 5_000).await,
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_create_that_succeeds_is_reaped_as_unclaimed() {
        let f = fake_browser(true, 5_000);
        // Cancel almost immediately; the detached task still finishes the spawn.
        assert_eq!(create_with_timeout(&f.state, 1).await, None);
        let st = f.state.clone();
        assert!(
            wait_until(|| st
                .inner
                .try_lock()
                .map(|i| i.sessions.len() == 1)
                .unwrap_or(false))
            .await,
            "detached spawn did not register the session"
        );
        assert_eq!(f.state.reap_idle_sessions().await, 1);
        assert_fully_released(&f).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_kills_whole_process_group_and_removes_dir() {
        let mut f = fake_browser(true, 5_000);
        f.state.unclaimed_timeout = Duration::from_secs(600);
        assert_eq!(
            create_with_timeout(&f.state, 5_000).await,
            Some(StatusCode::CREATED)
        );
        let id = f
            .state
            .inner
            .lock()
            .await
            .sessions
            .keys()
            .next()
            .cloned()
            .unwrap();
        let resp = build_router(f.state.clone())
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/sessions/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_fully_released(&f).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn group_is_killed_even_after_leader_was_reaped() {
        // Leader exits (and is reaped by try_wait in the readiness loop) while its child
        // keeps running; the guard must still kill the group via the stored PGID.
        let f = fake_browser_with(false, true, 5_000);
        assert_eq!(
            create_with_timeout(&f.state, 5_000).await,
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_fully_released(&f).await;
    }

    #[test]
    fn sweeps_only_stale_user_data_dirs() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("browserd-chromium-old/Default")).unwrap();
        std::fs::write(
            root.path().join("browserd-chromium-old/Default/Cookies"),
            "x",
        )
        .unwrap();
        std::fs::create_dir_all(root.path().join("unrelated")).unwrap();
        assert_eq!(sweep_stale_user_data_dirs(root.path()), 1);
        assert!(!root.path().join("browserd-chromium-old").exists());
        assert!(root.path().join("unrelated").exists());
    }

    #[test]
    fn reads_devtools_active_port() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(read_devtools_active_port(root.path()), None);
        std::fs::write(
            root.path().join("DevToolsActivePort"),
            "40123\n/devtools/browser/abc\n",
        )
        .unwrap();
        assert_eq!(
            read_devtools_active_port(root.path()).as_deref(),
            Some("ws://127.0.0.1:40123/devtools/browser/abc")
        );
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
