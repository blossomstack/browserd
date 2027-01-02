use std::collections::{HashMap, HashSet, VecDeque};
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use browserd::auth::constant_time_eq;
use browserd::cdp::CDP_MAX_MESSAGE_BYTES;
use browserd::downloads::{
    delete_download_file, list_downloads_in_dir, read_download_file, validate_download_filename,
};
use browserd::error::BrowserError;

/// Prefix of per-session temp `--user-data-dir` directories (swept at startup).
const USER_DATA_DIR_PREFIX: &str = "browserd-chromium-";
/// Prefix of per-session download directories (swept at startup).
const DOWNLOAD_DIR_PREFIX: &str = "browserd-dl-";
/// Max time to wait for the Xvfb display socket to appear.
const XVFB_READY_TIMEOUT: Duration = Duration::from_secs(5);
/// Max time to wait for x11vnc loopback RFB port to accept connections.
const X11VNC_READY_TIMEOUT: Duration = Duration::from_secs(5);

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

    /// x11vnc binary path or name (spawned on-demand for human takeover)
    #[arg(long, env = "X11VNC_BIN", default_value = "x11vnc")]
    x11vnc_bin: String,

    /// Idle timeout in seconds for an active human takeover x11vnc process
    #[arg(long, env = "LAUNCHER_VNC_IDLE_TIMEOUT_SECS", default_value_t = 300)]
    vnc_idle_timeout_secs: u64,

    /// Hard max TTL in seconds for an active human takeover x11vnc process
    #[arg(long, env = "LAUNCHER_VNC_MAX_TTL_SECS", default_value_t = 900)]
    vnc_max_ttl_secs: u64,

    /// Directory holding static noVNC web assets (served only via authenticated /novnc/*)
    #[arg(long, env = "LAUNCHER_NOVNC_DIR", default_value = "/usr/share/novnc")]
    novnc_dir: PathBuf,

    /// Base directory for per-session downloads (defaults to <temp_dir>/downloads)
    #[arg(long, env = "LAUNCHER_DOWNLOADS_DIR")]
    downloads_dir: Option<PathBuf>,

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

    /// If Chromium's renderer sandbox is unavailable (startup probe fails), run Chromium with
    /// --no-sandbox instead of refusing to start (NOT recommended: a renderer exploit then
    /// owns the whole sidecar, including other sessions' cookies)
    #[arg(long, env = "LAUNCHER_ALLOW_NO_SANDBOX", default_value_t = false, action = clap::ArgAction::Set)]
    allow_no_sandbox: bool,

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

/// How to run the sidecar so Chromium's sandbox works; appended to probe failures.
const SANDBOX_HINT: &str = "Run the sidecar as a non-root user with \
    `--security-opt seccomp=deploy/seccomp-chromium.json` (Docker's default profile blocks \
    user namespaces); see the README section \"Chromium sandbox\". To run Chromium with \
    --no-sandbox instead (NOT recommended), set LAUNCHER_ALLOW_NO_SANDBOX=true";

/// Chromium must never run as root: as root it refuses to start sandboxed, and a
/// compromised renderer would be root in the container.
fn check_not_root(euid: u32) -> Result<(), String> {
    if euid == 0 {
        Err(
            "refusing to run Chromium as root; run the sidecar as a non-root user \
             (the image's default USER browserd)"
                .to_string(),
        )
    } else {
        Ok(())
    }
}

/// Decide whether Chromium runs sandboxed from the startup probe result: sandboxed if it
/// works, fail closed if not, unless running without it was explicitly allowed.
fn resolve_sandbox(probe: Result<(), String>, allow_no_sandbox: bool) -> Result<bool, String> {
    match probe {
        Ok(()) => Ok(true),
        Err(e) if allow_no_sandbox => {
            tracing::warn!(
                "Chromium sandbox unavailable ({e}); LAUNCHER_ALLOW_NO_SANDBOX=true, so \
                 Chromium runs with --no-sandbox: a renderer exploit would control the \
                 whole sidecar"
            );
            Ok(false)
        }
        Err(e) => Err(format!("Chromium sandbox unavailable: {e}. {SANDBOX_HINT}")),
    }
}

/// Check that this process can do what Chromium's namespace sandbox does at zygote
/// start: clone into new user/PID/network namespaces, then chroot inside them. Fails if
/// seccomp blocks the clone (Docker's default profile), user namespaces are disabled, or
/// the new namespace gets no capabilities (Ubuntu's AppArmor userns restriction).
/// It does not write `uid_map`/`setgroups` as Chromium also does; if only that fails,
/// Chromium aborts with "No usable sandbox!", which the stderr tail reports per session.
#[cfg(target_os = "linux")]
fn probe_userns_sandbox() -> Result<(), String> {
    let flags = libc::CLONE_NEWUSER | libc::CLONE_NEWPID | libc::CLONE_NEWNET | libc::SIGCHLD;
    // SAFETY: a fork-like raw clone (no CLONE_VM, NULL stack: the child runs on a
    // copy-on-write copy of this stack). The child only calls the async-signal-safe
    // chroot(2) and _exit(2), never returns, allocates or touches locks.
    let pid = unsafe {
        // s390 swaps clone's first two arguments.
        #[cfg(target_arch = "s390x")]
        {
            libc::syscall(libc::SYS_clone, 0, flags as libc::c_ulong, 0, 0, 0)
        }
        #[cfg(not(target_arch = "s390x"))]
        {
            libc::syscall(libc::SYS_clone, flags as libc::c_ulong, 0, 0, 0, 0)
        }
    };
    if pid < 0 {
        return Err(format!(
            "cannot create a user namespace: clone(CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET) \
             failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // Child, inside the new namespaces.
        unsafe {
            let code = if libc::chroot(c"/".as_ptr()) == 0 {
                0
            } else {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(255)
                    .clamp(1, 255)
            };
            libc::_exit(code);
        }
    }
    let mut status = 0;
    // SAFETY: waiting for the child cloned above.
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::__WALL) };
    if waited < 0 {
        return Err(format!(
            "sandbox probe: waitpid failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        return Ok(());
    }
    let cause = if libc::WIFEXITED(status) {
        std::io::Error::from_raw_os_error(libc::WEXITSTATUS(status)).to_string()
    } else {
        format!("probe terminated, wait status {status}")
    };
    Err(format!(
        "a user namespace was created but has no privileges inside it (chroot failed: \
         {cause}); on Ubuntu 23.10+ this is kernel.apparmor_restrict_unprivileged_userns=1 \
         confining an unconfined process"
    ))
}

/// Chromium on other platforms uses its own, OS-provided sandbox.
#[cfg(not(target_os = "linux"))]
fn probe_userns_sandbox() -> Result<(), String> {
    Ok(())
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

/// Last lines Chromium wrote to stderr, kept (in memory only) to explain an early exit
/// such as "No usable sandbox!". The pipe is drained for the whole session so Chromium
/// never blocks on a full pipe.
#[derive(Clone, Default)]
struct StderrTail(Arc<std::sync::Mutex<VecDeque<String>>>);

impl StderrTail {
    const MAX_LINES: usize = 10;
    const MAX_LINE_CHARS: usize = 400;

    fn push(&self, line: &str) {
        let line: String = line.chars().take(Self::MAX_LINE_CHARS).collect();
        let mut lines = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if lines.len() == Self::MAX_LINES {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    fn drain(&self, stderr: tokio::process::ChildStderr) -> tokio::task::JoinHandle<()> {
        let tail = self.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut lines = tokio::io::BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tail.push(&line);
            }
        })
    }

    fn summary(&self) -> String {
        let lines = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if lines.is_empty() {
            return "no output on stderr".to_string();
        }
        let joined = lines
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" | ");
        if joined.contains("No usable sandbox") {
            format!("{joined} (the Chromium sandbox could not start; see the README section \"Chromium sandbox\")")
        } else {
            joined
        }
    }
}

struct ManagedVnc {
    x11vnc: ProcessGroupGuard,
    rfb_addr: String,
    started_at: Instant,
    last_activity: Arc<Mutex<Instant>>,
    idle_timeout: Duration,
    max_ttl: Duration,
}

impl ManagedVnc {
    fn is_expired_or_dead(&mut self, idle: Duration) -> bool {
        self.x11vnc.has_exited()
            || self.started_at.elapsed() >= self.max_ttl
            || idle >= self.idle_timeout
    }
}

struct ManagedChromiumSession {
    id: String,
    display: u32,
    upstream_ws_url: String,
    // Field order matters for drop: stop x11vnc before Chromium, then Xvfb, then temp dirs.
    vnc: Option<ManagedVnc>,
    chromium: ProcessGroupGuard,
    xvfb: ProcessGroupGuard,
    #[allow(dead_code)] // held only for its Drop (removes the dir)
    user_data_dir: TempDirGuard,
    download_dir: TempDirGuard,
    last_activity: Arc<Mutex<Instant>>,
    idle_timeout: Duration,
    created: Instant,
    /// Set once a client attaches via `/cdp/{id}`.
    claimed: Arc<AtomicBool>,
}

impl ManagedChromiumSession {
    async fn stop_vnc(&mut self) {
        if let Some(mut vnc) = self.vnc.take() {
            vnc.x11vnc.shutdown().await;
            tracing::info!(
                session_id = %self.id,
                xvfb_display = self.display,
                "stopped on-demand x11vnc"
            );
        }
    }

    async fn shutdown(mut self) {
        self.stop_vnc().await;
        self.chromium.shutdown().await;
        self.xvfb.shutdown().await;
        tracing::info!(
            session_id = %self.id,
            xvfb_display = self.display,
            "destroyed Chromium + Xvfb session"
        );
        // TempDirGuard removes user-data-dir and download_dir on drop.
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
    x11vnc_bin: String,
    vnc_idle_timeout: Duration,
    vnc_max_ttl: Duration,
    novnc_dir: PathBuf,
    downloads_dir: PathBuf,
    default_viewport_width: u32,
    default_viewport_height: u32,
    default_user_agent: Option<String>,
    token: Option<String>,
    /// Chromium runs with its renderer sandbox (false only after a failed startup probe
    /// with LAUNCHER_ALLOW_NO_SANDBOX=true).
    sandbox: bool,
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
        let downloads_dir = cli
            .downloads_dir
            .clone()
            .unwrap_or_else(|| temp_dir.join("downloads"));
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
            x11vnc_bin: cli.x11vnc_bin.clone(),
            vnc_idle_timeout: Duration::from_secs(cli.vnc_idle_timeout_secs.clamp(10, 86_400)),
            vnc_max_ttl: Duration::from_secs(cli.vnc_max_ttl_secs.clamp(10, 86_400)),
            novnc_dir: cli.novnc_dir.clone(),
            downloads_dir,
            default_viewport_width: cli.viewport_width,
            default_viewport_height: cli.viewport_height,
            default_user_agent,
            token,
            sandbox: true,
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
    /// Also stops expired/dead per-session `x11vnc` processes without tearing down Chromium.
    async fn reap_idle_sessions(&self) -> usize {
        let mut to_reap = Vec::new();
        let mut vnc_to_stop = Vec::new();
        {
            let mut inner = self.inner.lock().await;
            let mut expired_ids = Vec::new();
            for (id, sess) in inner.sessions.iter_mut() {
                if let Some(ref mut vnc) = sess.vnc {
                    let vnc_idle = vnc.last_activity.lock().await.elapsed();
                    if vnc.is_expired_or_dead(vnc_idle) {
                        if let Some(dead) = sess.vnc.take() {
                            vnc_to_stop.push((id.clone(), dead));
                        }
                    } else {
                        // Keep the Chromium session alive while a human takeover is active.
                        *sess.last_activity.lock().await = Instant::now();
                    }
                }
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
        for (id, mut vnc) in vnc_to_stop {
            vnc.x11vnc.shutdown().await;
            tracing::info!(session_id = %id, "reaped expired/exited x11vnc");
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
fn sweep_stale_dirs_with_prefix(root: &Path, prefix: &str) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(prefix)
            && entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
            && std::fs::remove_dir_all(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

fn sweep_stale_user_data_dirs(temp_dir: &Path) -> usize {
    sweep_stale_dirs_with_prefix(temp_dir, USER_DATA_DIR_PREFIX)
}

fn build_router(state: LauncherState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route(
            "/sessions",
            post(create_session_handler).get(list_sessions_handler),
        )
        .route("/sessions/{id}", delete(delete_session_handler))
        .route(
            "/sessions/{id}/vnc",
            post(start_vnc_handler).delete(stop_vnc_handler),
        )
        .route("/sessions/{id}/downloads", get(list_downloads_handler))
        .route(
            "/sessions/{id}/downloads/{filename}",
            get(get_download_handler).delete(delete_download_handler),
        )
        .route("/cdp/{id}", get(cdp_proxy_handler))
        .route("/vnc/{id}", get(vnc_proxy_handler))
        .route("/novnc/{*path}", get(novnc_asset_handler))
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
            "sandbox": state.sandbox,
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
            let download_dir = state
                .downloads_dir
                .join(format!("{DOWNLOAD_DIR_PREFIX}{session_id}"));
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
                    "download_dir": download_dir.to_string_lossy(),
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

async fn start_vnc_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }

    let (display, already_running, idle_secs, max_ttl_secs) = {
        let mut inner = state.inner.lock().await;
        let Some(sess) = inner.sessions.get_mut(&id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("session not found: {id}") })),
            )
                .into_response();
        };
        if let Some(ref mut vnc) = sess.vnc {
            let vnc_idle = vnc.last_activity.lock().await.elapsed();
            if !vnc.is_expired_or_dead(vnc_idle) {
                *vnc.last_activity.lock().await = Instant::now();
                *sess.last_activity.lock().await = Instant::now();
                (
                    sess.display,
                    true,
                    vnc.idle_timeout.as_secs(),
                    vnc.max_ttl.as_secs(),
                )
            } else {
                let mut dead = sess.vnc.take().unwrap();
                drop(inner);
                dead.x11vnc.shutdown().await;
                return start_vnc_fresh(state, id).await;
            }
        } else {
            (
                sess.display,
                false,
                state.vnc_idle_timeout.as_secs(),
                state.vnc_max_ttl.as_secs(),
            )
        }
    };

    if already_running {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "ws_path": format!("/vnc/{id}"),
                "display": display,
                "idle_timeout_secs": idle_secs,
                "max_ttl_secs": max_ttl_secs,
            })),
        )
            .into_response();
    }

    start_vnc_fresh(state, id).await
}

async fn start_vnc_fresh(state: LauncherState, id: String) -> Response {
    let display_num = {
        let inner = state.inner.lock().await;
        let Some(sess) = inner.sessions.get(&id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("session not found: {id}") })),
            )
                .into_response();
        };
        sess.display
    };

    // Bind an ephemeral loopback port to pick a free port for x11vnc (never exposed off-host).
    let rfb_port = match std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr().map(|a| a.port()))
    {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": format!("failed to allocate loopback RFB port: {e}") })),
            )
                .into_response();
        }
    };
    let rfb_addr = format!("127.0.0.1:{rfb_port}");

    let mut cmd = Command::new(&state.x11vnc_bin);
    cmd.args([
        "-display",
        &format!(":{display_num}"),
        "-localhost",
        "-listen",
        "127.0.0.1",
        "-rfbport",
        &rfb_port.to_string(),
        "-nopw",
        "-shared",
        "-noxdamage",
        "-forever",
        "-quiet",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(unix)]
    cmd.process_group(0);

    let mut x11vnc = match cmd.spawn() {
        Ok(c) => ProcessGroupGuard::new(c),
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": format!("failed to spawn x11vnc ('{}'): {e}", state.x11vnc_bin) })),
            )
                .into_response();
        }
    };

    let deadline = Instant::now() + X11VNC_READY_TIMEOUT;
    loop {
        if x11vnc.has_exited() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "x11vnc exited immediately" })),
            )
                .into_response();
        }
        if TcpStream::connect(&rfb_addr).await.is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            x11vnc.shutdown().await;
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "x11vnc did not become ready on loopback" })),
            )
                .into_response();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let now = Instant::now();
    let vnc = ManagedVnc {
        x11vnc,
        rfb_addr,
        started_at: now,
        last_activity: Arc::new(Mutex::new(now)),
        idle_timeout: state.vnc_idle_timeout,
        max_ttl: state.vnc_max_ttl,
    };

    let previous = {
        let mut inner = state.inner.lock().await;
        let Some(sess) = inner.sessions.get_mut(&id) else {
            drop(inner);
            let mut v = vnc;
            v.x11vnc.shutdown().await;
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("session not found: {id}") })),
            )
                .into_response();
        };
        *sess.last_activity.lock().await = Instant::now();
        sess.vnc.replace(vnc)
    };
    if let Some(mut old) = previous {
        old.x11vnc.shutdown().await;
    }

    tracing::info!(
        session_id = %id,
        xvfb_display = display_num,
        "started on-demand loopback x11vnc"
    );

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "ws_path": format!("/vnc/{id}"),
            "display": display_num,
            "idle_timeout_secs": state.vnc_idle_timeout.as_secs(),
            "max_ttl_secs": state.vnc_max_ttl.as_secs(),
        })),
    )
        .into_response()
}

async fn stop_vnc_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }

    let vnc = {
        let mut inner = state.inner.lock().await;
        let Some(sess) = inner.sessions.get_mut(&id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("session not found: {id}") })),
            )
                .into_response();
        };
        sess.vnc.take()
    };

    if let Some(mut v) = vnc {
        v.x11vnc.shutdown().await;
        tracing::info!(session_id = %id, "stopped on-demand x11vnc");
    }

    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

async fn vnc_proxy_handler(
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
        inner.sessions.get(&id).and_then(|s| {
            let vnc = s.vnc.as_ref()?;
            Some((
                vnc.rfb_addr.clone(),
                Arc::clone(&vnc.last_activity),
                Arc::clone(&s.last_activity),
            ))
        })
    };

    let Some((rfb_addr, vnc_activity, sess_activity)) = lookup else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "no active x11vnc for session" })),
        )
            .into_response();
    };

    *vnc_activity.lock().await = Instant::now();
    *sess_activity.lock().await = Instant::now();
    ws.protocols(["binary"]).on_upgrade(move |client_ws| {
        proxy_vnc_ws(client_ws, rfb_addr, vnc_activity, sess_activity, id)
    })
}

async fn proxy_vnc_ws(
    client_ws: WebSocket,
    rfb_addr: String,
    vnc_activity: Arc<Mutex<Instant>>,
    sess_activity: Arc<Mutex<Instant>>,
    session_id: String,
) {
    let tcp = match TcpStream::connect(&rfb_addr).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(session_id = %session_id, "failed to connect loopback x11vnc RFB: {e}");
            return;
        }
    };
    let _ = tcp.set_nodelay(true);
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();
    let (mut ws_tx, mut ws_rx) = client_ws.split();

    let v_act = Arc::clone(&vnc_activity);
    let s_act = Arc::clone(&sess_activity);
    let ws_to_tcp = async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                AxumWsMsg::Binary(data) => {
                    let now = Instant::now();
                    *v_act.lock().await = now;
                    *s_act.lock().await = now;
                    if tcp_tx.write_all(&data).await.is_err() {
                        break;
                    }
                }
                AxumWsMsg::Close(_) => break,
                AxumWsMsg::Ping(_) | AxumWsMsg::Pong(_) | AxumWsMsg::Text(_) => {}
            }
        }
        let _ = tcp_tx.shutdown().await;
    };

    let tcp_to_ws = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tcp_rx.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = ws_tx.close().await;
                    break;
                }
                Ok(n) => {
                    if ws_tx
                        .send(AxumWsMsg::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    };

    tokio::select! {
        _ = ws_to_tcp => {},
        _ = tcp_to_ws => {},
    }
}

fn is_safe_novnc_relpath(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.starts_with('.'))
}

fn novnc_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        _ => "application/octet-stream",
    }
}

async fn novnc_asset_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath(rel): AxumPath<String>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }
    if !is_safe_novnc_relpath(&rel) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid asset path" })),
        )
            .into_response();
    }
    let root = match std::fs::canonicalize(&state.novnc_dir) {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "noVNC assets unavailable" })),
            )
                .into_response();
        }
    };
    let candidate = root.join(&rel);
    let canon = match std::fs::canonicalize(&candidate) {
        Ok(c) if c.starts_with(&root) && c.is_file() => c,
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "asset not found" })),
            )
                .into_response();
        }
    };
    match tokio::fs::read(&canon).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, novnc_content_type(&canon)),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "asset not found" })),
        )
            .into_response(),
    }
}

async fn session_download_dir(state: &LauncherState, id: &str) -> Option<PathBuf> {
    let inner = state.inner.lock().await;
    inner
        .sessions
        .get(id)
        .map(|s| s.download_dir.path().to_path_buf())
}

async fn list_downloads_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }
    let Some(dir) = session_download_dir(&state, &id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("session not found: {id}") })),
        )
            .into_response();
    };
    match list_downloads_in_dir(&dir) {
        Ok(downloads) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "downloads": downloads })),
        )
            .into_response(),
        Err(e) => (e.status_code(), Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn get_download_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath((id, filename)): AxumPath<(String, String)>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }
    if let Err(e) = validate_download_filename(&filename) {
        return (e.status_code(), Json(json!({ "error": e.to_string() }))).into_response();
    }
    let Some(dir) = session_download_dir(&state, &id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("session not found: {id}") })),
        )
            .into_response();
    };
    match read_download_file(&dir, &filename) {
        Ok(bytes) => {
            let disposition = format!("attachment; filename=\"{filename}\"");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::CONTENT_DISPOSITION, disposition),
                    (header::CACHE_CONTROL, "no-store".to_string()),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => (
            e.status_code(),
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_download_handler(
    State(state): State<LauncherState>,
    headers: HeaderMap,
    AxumPath((id, filename)): AxumPath<(String, String)>,
) -> Response {
    if let Err(resp) = state.verify_auth(&headers) {
        return resp;
    }
    if let Err(e) = validate_download_filename(&filename) {
        return (e.status_code(), Json(json!({ "error": e.to_string() }))).into_response();
    }
    let Some(dir) = session_download_dir(&state, &id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("session not found: {id}") })),
        )
            .into_response();
    };
    match delete_download_file(&dir, &filename) {
        Ok(deleted) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "deleted": deleted })),
        )
            .into_response(),
        Err(BrowserError::InvalidArgument(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
        Err(e) => (
            e.status_code(),
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": e.to_string() })),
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
    with_cdp_limits(ws)
        .on_upgrade(move |client_ws| proxy_cdp_ws(client_ws, upstream_ws_url, last_activity, id))
}

/// The browserd hop of the CDP proxy accepts what browserd's own CDP client does
/// ([`CDP_MAX_MESSAGE_BYTES`]), as does the Chromium hop ([`upstream_ws_config`]).
/// Chromium sends every CDP message as a single frame, so tungstenite's default 16 MiB
/// frame limit would end the proxy (and browserd's session with it) on the first big
/// reply, e.g. a `DOM.getDocument` or `outerHTML` of a large app like the GCP console.
fn with_cdp_limits(ws: WebSocketUpgrade) -> WebSocketUpgrade {
    ws.max_message_size(CDP_MAX_MESSAGE_BYTES)
        .max_frame_size(CDP_MAX_MESSAGE_BYTES)
}

/// WebSocket limits for the upstream (Chromium) hop of the CDP proxy.
fn upstream_ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(CDP_MAX_MESSAGE_BYTES))
        .max_frame_size(Some(CDP_MAX_MESSAGE_BYTES))
}

/// Relay CDP messages between browserd and Chromium until either side closes. Why
/// the relay ended is logged, so a dropped CDP connection can be told apart from a
/// Chromium crash (reaped, logged separately) or a normal close.
async fn proxy_cdp_ws(
    client_ws: WebSocket,
    upstream_ws_url: String,
    last_activity: Arc<Mutex<Instant>>,
    session_id: String,
) {
    let upstream = match connect_async_with_config(
        &upstream_ws_url,
        Some(upstream_ws_config()),
        false,
    )
    .await
    {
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
        loop {
            let msg = match client_rx.next().await {
                None => return "browserd disconnected".to_string(),
                Some(Err(e)) => return format!("reading from browserd failed: {e}"),
                Some(Ok(msg)) => msg,
            };
            *act_c2u.lock().await = Instant::now();
            let converted = match msg {
                AxumWsMsg::Text(t) => TungMsg::Text(t.as_str().into()),
                AxumWsMsg::Binary(b) => TungMsg::Binary(b),
                AxumWsMsg::Ping(p) => TungMsg::Ping(p),
                AxumWsMsg::Pong(p) => TungMsg::Pong(p),
                AxumWsMsg::Close(_) => {
                    let _ = up_tx.close().await;
                    return "browserd closed the connection".to_string();
                }
            };
            if let Err(e) = up_tx.send(converted).await {
                return format!("writing to Chromium failed: {e}");
            }
        }
    };

    // Only browserd-issued commands count as activity: a page that keeps emitting
    // CDP events (polling, websockets) must not keep Chromium alive forever.
    let u2c = async move {
        loop {
            let msg = match up_rx.next().await {
                None => return "Chromium disconnected".to_string(),
                Some(Err(e)) => return format!("reading from Chromium failed: {e}"),
                Some(Ok(msg)) => msg,
            };
            let converted = match msg {
                TungMsg::Text(t) => AxumWsMsg::Text(t.as_str().into()),
                TungMsg::Binary(b) => AxumWsMsg::Binary(b),
                TungMsg::Ping(p) => AxumWsMsg::Ping(p),
                TungMsg::Pong(p) => AxumWsMsg::Pong(p),
                TungMsg::Close(_) => {
                    let _ = client_tx.close().await;
                    return "Chromium closed the connection".to_string();
                }
                TungMsg::Frame(_) => continue,
            };
            if let Err(e) = client_tx.send(converted).await {
                return format!("writing to browserd failed: {e}");
            }
        }
    };

    let reason = tokio::select! {
        r = c2u => r,
        r = u2c => r,
    };
    if reason.contains("failed") {
        tracing::warn!(session_id = %session_id, "CDP proxy connection ended: {reason}");
    } else {
        tracing::info!(session_id = %session_id, "CDP proxy connection ended: {reason}");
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

    let download_dir = TempDirGuard {
        path: Some(
            state
                .downloads_dir
                .join(format!("{DOWNLOAD_DIR_PREFIX}{}", p.session_id)),
        ),
    };
    tokio::fs::create_dir_all(download_dir.path())
        .await
        .map_err(|e| format!("failed to create temp download_dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ =
            std::fs::set_permissions(download_dir.path(), std::fs::Permissions::from_mode(0o700));
    }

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

    if !state.sandbox {
        chrome_cmd.arg("--no-sandbox");
    }
    if let Some(ref ua) = p.user_agent {
        chrome_cmd.arg(format!("--user-agent={ua}"));
    }
    chrome_cmd
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    chrome_cmd.process_group(0);

    let mut child = chrome_cmd
        .spawn()
        .map_err(|e| format!("failed to spawn Chromium ('{}'): {e}", state.chromium_bin))?;
    let stderr_tail = StderrTail::default();
    let mut stderr_reader = child.stderr.take().map(|e| stderr_tail.drain(e));
    let mut chromium = ProcessGroupGuard::new(child);

    // Poll DevToolsActivePort until the CDP server is listening. On any early return
    // the guards SIGKILL both process groups and remove the user-data-dir.
    let deadline = Instant::now() + Duration::from_millis(state.startup_timeout_ms);
    let upstream_ws_url = loop {
        if chromium.has_exited() {
            // Let the reader catch the last lines (e.g. "No usable sandbox!").
            if let Some(reader) = stderr_reader.as_mut() {
                let _ = tokio::time::timeout(Duration::from_millis(500), reader).await;
            }
            return Err(format!("Chromium exited early: {}", stderr_tail.summary()));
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
        vnc: None,
        chromium,
        xvfb,
        user_data_dir,
        download_dir,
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

    let mut state = LauncherState::from_cli(&cli);
    check_bind_auth(&cli.bind, state.token.is_some(), cli.allow_unauthenticated)
        .map_err(anyhow::Error::msg)?;
    #[cfg(unix)]
    check_not_root(unsafe { libc::geteuid() }).map_err(anyhow::Error::msg)?;
    if std::env::var_os("LAUNCHER_NO_SANDBOX").is_some() {
        tracing::warn!(
            "LAUNCHER_NO_SANDBOX is no longer supported and is ignored: the sandbox is always \
             on; see LAUNCHER_ALLOW_NO_SANDBOX"
        );
    }
    state.sandbox = resolve_sandbox(probe_userns_sandbox(), cli.allow_no_sandbox)
        .map_err(anyhow::Error::msg)?;
    if state.token.is_none() {
        tracing::warn!("LAUNCHER_TOKEN is unset: /sessions and /cdp/* are unauthenticated");
    }
    std::fs::create_dir_all(&state.temp_dir)?;
    std::fs::create_dir_all(&state.downloads_dir)?;
    let swept = sweep_stale_user_data_dirs(&state.temp_dir);
    if swept > 0 {
        tracing::warn!(
            count = swept,
            "removed stale Chromium user-data-dirs from a previous run"
        );
    }
    let swept_dl = sweep_stale_dirs_with_prefix(&state.downloads_dir, DOWNLOAD_DIR_PREFIX);
    if swept_dl > 0 {
        tracing::warn!(
            count = swept_dl,
            "removed stale per-session download dirs from a previous run"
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
        sandbox = state.sandbox,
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
            x11vnc_bin: "nonexistent-x11vnc-bin".to_string(),
            vnc_idle_timeout_secs: 300,
            vnc_max_ttl_secs: 900,
            novnc_dir: PathBuf::from("/usr/share/novnc"),
            downloads_dir: None,
            viewport_width: 1440,
            viewport_height: 900,
            user_agent: None,
            token: token.map(str::to_string),
            allow_no_sandbox: false,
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
        assert_eq!(body["sandbox"], true);
    }

    #[test]
    fn sandbox_fails_closed_unless_explicitly_allowed() {
        assert_eq!(resolve_sandbox(Ok(()), false), Ok(true));
        assert_eq!(resolve_sandbox(Ok(()), true), Ok(true));
        let err = resolve_sandbox(Err("clone failed: EPERM".into()), false).unwrap_err();
        assert!(err.contains("Chromium sandbox unavailable: clone failed: EPERM"));
        assert!(err.contains("seccomp-chromium.json"));
        assert!(err.contains("LAUNCHER_ALLOW_NO_SANDBOX=true"));
        assert_eq!(resolve_sandbox(Err("x".into()), true), Ok(false));
    }

    #[test]
    fn refuses_to_run_chromium_as_root() {
        assert!(check_not_root(0).is_err());
        assert!(check_not_root(10001).is_ok());
    }

    #[test]
    fn stderr_tail_keeps_last_lines_and_flags_sandbox_failures() {
        let tail = StderrTail::default();
        assert_eq!(tail.summary(), "no output on stderr");
        for i in 0..15 {
            tail.push(&format!("line {i}"));
        }
        let s = tail.summary();
        assert!(s.starts_with("line 5 | ") && s.ends_with("line 14"), "{s}");
        tail.push("ERROR:zygote_host_impl_linux.cc(130)] No usable sandbox! ...");
        assert!(tail
            .summary()
            .contains("see the README section \"Chromium sandbox\""));
        tail.push(&"x".repeat(10_000));
        let lines = tail.0.lock().unwrap();
        assert_eq!(lines.len(), StderrTail::MAX_LINES);
        assert_eq!(lines.back().unwrap().len(), StderrTail::MAX_LINE_CHARS);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn chromium_sandbox_failure_is_reported_to_the_client() {
        let f = fake_browser(false, 5000);
        std::fs::write(
            &f.state.chromium_bin,
            "#!/bin/sh
echo 'ERROR:zygote_host_impl_linux.cc] No usable sandbox!' >&2
exit 1
",
        )
        .unwrap();
        let app = build_router(f.state.clone());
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
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let err = body["error"].as_str().unwrap();
        assert!(err.starts_with("Chromium exited early: "), "{err}");
        assert!(err.contains("No usable sandbox!"), "{err}");
        assert!(err.contains("Chromium sandbox"), "{err}");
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
        state.downloads_dir = root.path().join("downloads");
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

    /// Regression: the proxy used tungstenite's default 16 MiB frame limit towards
    /// Chromium, so a single big CDP reply (the GCP console's `DOM.getDocument`) ended
    /// the relay and browserd respawned the session. Both directions must carry
    /// messages up to browserd's own limit.
    #[tokio::test]
    async fn cdp_proxy_relays_messages_over_16_mib_both_ways() {
        use tokio_tungstenite::tungstenite::Message as M;
        const BIG: usize = 24 * 1024 * 1024;

        // Fake Chromium: echoes the size of what it got, then sends one BIG message.
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = up.accept().await.unwrap();
            let mut ws =
                tokio_tungstenite::accept_async_with_config(tcp, Some(upstream_ws_config()))
                    .await
                    .unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if let M::Text(t) = msg {
                    ws.send(M::Text(format!("got:{}", t.len()).into()))
                        .await
                        .unwrap();
                    ws.send(M::Text("x".repeat(BIG).into())).await.unwrap();
                }
            }
        });

        let upstream = format!("ws://{up_addr}/devtools/browser/fake");
        let app = Router::new().route(
            "/cdp",
            get(move |ws: WebSocketUpgrade| {
                let upstream = upstream.clone();
                async move {
                    with_cdp_limits(ws).on_upgrade(move |c| {
                        proxy_cdp_ws(
                            c,
                            upstream,
                            Arc::new(Mutex::new(Instant::now())),
                            "t".into(),
                        )
                    })
                }
            }),
        );
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(front, app).await.unwrap() });

        let cfg = upstream_ws_config();
        let (mut client, _) = tokio_tungstenite::connect_async_with_config(
            format!("ws://{front_addr}/cdp"),
            Some(cfg),
            false,
        )
        .await
        .unwrap();
        client.send(M::Text("y".repeat(BIG).into())).await.unwrap();
        let mut got = Vec::new();
        while got.len() < 2 {
            match tokio::time::timeout(Duration::from_secs(20), client.next()).await {
                Ok(Some(Ok(M::Text(t)))) => got.push(t.len()),
                other => panic!(
                    "proxy dropped the connection: {:?}",
                    other.map(|o| o.map(|r| r.map(|m| m.len())))
                ),
            }
        }
        assert_eq!(got, vec![format!("got:{BIG}").len(), BIG]);
    }
}
