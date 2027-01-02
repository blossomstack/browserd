use std::collections::HashMap;
use std::net::TcpListener;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, oneshot, Mutex};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async_with_config, MaybeTlsStream, WebSocketStream};

use crate::config::LightpandaConfig;
use crate::error::{BrowserError, Result};

type WsSink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;

#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
}

/// Events that must never be dropped, routed to their own unbounded stream instead of
/// the lossy broadcast: a lost `Fetch.requestPaused` would stall a request forever,
/// a lost `Target.attachedToTarget` would leave a new popup paused without its guard, and
/// lost `WebAuthn.*` events could drop newly registered passkeys or `signCount` updates.
const LOSSLESS_EVENTS: [&str; 4] = [
    "Fetch.requestPaused",
    "Target.attachedToTarget",
    "WebAuthn.credentialAdded",
    "WebAuthn.credentialAsserted",
];

type LosslessSinks =
    Arc<std::sync::Mutex<HashMap<&'static str, tokio::sync::mpsc::UnboundedSender<CdpEvent>>>>;

/// Pure-Rust Chrome DevTools Protocol (CDP) client over WebSocket (`tokio-tungstenite`).
pub struct CdpClient {
    lossless: LosslessSinks,
    sink: Arc<Mutex<WsSink>>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>,
    events_tx: broadcast::Sender<CdpEvent>,
    next_id: AtomicU64,
    reader_handle: tokio::task::JoinHandle<()>,
    /// Set (under the `pending` lock) once the reader stopped, so no call can register
    /// after the final drain and then wait out its whole timeout.
    closed: Arc<AtomicBool>,
    timeout: Duration,
}

impl CdpClient {
    /// Connect to a CDP WebSocket URL (e.g. `ws://127.0.0.1:9222/devtools/browser/...`)
    /// or an HTTP debugging endpoint (`http://127.0.0.1:9222`) via `/json/version` discovery.
    pub async fn connect(endpoint: &str, timeout: Duration) -> Result<Self> {
        Self::connect_with_bearer(endpoint, timeout, None).await
    }

    /// Connect to a CDP WebSocket URL with an optional `Authorization: Bearer <token>` header.
    pub async fn connect_with_bearer(
        endpoint: &str,
        timeout: Duration,
        bearer: Option<&str>,
    ) -> Result<Self> {
        let ws_url = resolve_cdp_ws_url(endpoint, timeout).await?;
        let mut request = ws_url.as_str().into_client_request().map_err(|e| {
            BrowserError::Internal(format!("invalid CDP WebSocket URL ({ws_url}): {e}"))
        })?;
        if let Some(tok) = bearer.map(str::trim).filter(|t| !t.is_empty()) {
            let hdr =
                axum::http::HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|_| {
                    BrowserError::Config("invalid launcher_token header value".to_string())
                })?;
            request
                .headers_mut()
                .insert(axum::http::header::AUTHORIZATION, hdr);
        }
        let (ws_stream, _) = tokio::time::timeout(
            timeout,
            connect_async_with_config(request, Some(cdp_ws_config()), false),
        )
        .await
        .map_err(|_| BrowserError::Internal(format!("CDP connect timed out: {ws_url}")))?
        .map_err(|e| {
            BrowserError::Internal(format!("CDP WebSocket connect failed ({ws_url}): {e}"))
        })?;

        let (sink, mut stream) = ws_stream.split();
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel(128);
        let lossless: LosslessSinks = Arc::new(std::sync::Mutex::new(HashMap::new()));

        let closed = Arc::new(AtomicBool::new(false));
        let closed_reader = Arc::clone(&closed);
        let pending_reader = Arc::clone(&pending);
        let events_reader = events_tx.clone();
        let lossless_reader = Arc::clone(&lossless);

        let reader_handle = tokio::spawn(async move {
            let end: std::result::Result<String, String> = loop {
                let Some(msg_res) = stream.next().await else {
                    break Ok("stream ended".to_string());
                };
                match msg_res {
                    Ok(Message::Text(txt)) => {
                        if let Some(val) = parse_cdp_message(txt.as_ref()) {
                            if let Some(id) = val.get("id").and_then(|v| v.as_u64()) {
                                let tx = pending_reader.lock().await.remove(&id);
                                if let Some(tx) = tx {
                                    if let Some(err) = val.get("error") {
                                        let msg = err
                                            .get("message")
                                            .and_then(|m| m.as_str())
                                            .unwrap_or("unknown CDP error");
                                        let _ = tx.send(Err(BrowserError::Internal(format!(
                                            "CDP error: {msg}"
                                        ))));
                                    } else {
                                        let res = val.get("result").cloned().unwrap_or(Value::Null);
                                        let _ = tx.send(Ok(res));
                                    }
                                }
                            } else if let Some(method) = val.get("method").and_then(|m| m.as_str())
                            {
                                let params = val.get("params").cloned().unwrap_or(Value::Null);
                                let ev = CdpEvent {
                                    method: method.to_string(),
                                    params,
                                };
                                // See `LOSSLESS_EVENTS`: never through the lossy broadcast
                                // when someone subscribed to them.
                                let ev = {
                                    let sinks =
                                        lossless_reader.lock().unwrap_or_else(|p| p.into_inner());
                                    match sinks.get(ev.method.as_str()) {
                                        Some(tx) => tx.send(ev).err().map(|e| e.0),
                                        None => Some(ev),
                                    }
                                };
                                if let Some(ev) = ev {
                                    let _ = events_reader.send(ev);
                                }
                            }
                        }
                    }
                    Ok(Message::Close(frame)) => {
                        break Ok(format!("closed by peer ({frame:?})"));
                    }
                    Err(e) => break Err(format!("read error: {e}")),
                    _ => {}
                }
            };
            // Logged so a dropped connection (e.g. a message over the size limit) can be
            // told apart from a reaped or crashed browser.
            match end {
                Ok(why) => tracing::info!("CDP WebSocket connection ended: {why}"),
                Err(why) => tracing::warn!("CDP WebSocket connection ended: {why}"),
            }

            // Fail any in-flight requests if the socket closes unexpectedly
            let mut guard = pending_reader.lock().await;
            closed_reader.store(true, Ordering::SeqCst);
            for (_, tx) in guard.drain() {
                let _ = tx.send(Err(BrowserError::Internal(
                    "CDP WebSocket connection closed".to_string(),
                )));
            }
        });

        Ok(Self {
            lossless,
            sink: Arc::new(Mutex::new(sink)),
            pending,
            events_tx,
            next_id: AtomicU64::new(1),
            reader_handle,
            closed,
            timeout,
        })
    }

    /// True once the underlying WebSocket has closed (remote hang-up or error).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.reader_handle.is_finished()
    }

    /// Lossless, unbounded stream of `Fetch.requestPaused` events (diverted from the
    /// lossy broadcast). Only one subscriber; a new call replaces the previous one.
    pub fn subscribe_fetch_paused(&self) -> tokio::sync::mpsc::UnboundedReceiver<CdpEvent> {
        self.subscribe_lossless("Fetch.requestPaused")
    }

    /// Lossless stream of `Target.attachedToTarget` events (same rules as
    /// [`Self::subscribe_fetch_paused`]).
    pub fn subscribe_attached_targets(&self) -> tokio::sync::mpsc::UnboundedReceiver<CdpEvent> {
        self.subscribe_lossless("Target.attachedToTarget")
    }

    /// Lossless stream of `WebAuthn.credentialAdded` events.
    pub fn subscribe_webauthn_added(&self) -> tokio::sync::mpsc::UnboundedReceiver<CdpEvent> {
        self.subscribe_lossless("WebAuthn.credentialAdded")
    }

    /// Lossless stream of `WebAuthn.credentialAsserted` events.
    pub fn subscribe_webauthn_asserted(&self) -> tokio::sync::mpsc::UnboundedReceiver<CdpEvent> {
        self.subscribe_lossless("WebAuthn.credentialAsserted")
    }

    /// `method` must be one of [`LOSSLESS_EVENTS`]. Only one subscriber per method; a new
    /// call replaces the previous one.
    fn subscribe_lossless(
        &self,
        method: &'static str,
    ) -> tokio::sync::mpsc::UnboundedReceiver<CdpEvent> {
        debug_assert!(LOSSLESS_EVENTS.contains(&method));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.lossless
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(method, tx);
        rx
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.call_with_session(method, params, None).await
    }

    pub async fn call_with_session(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().await;
            if self.is_closed() {
                return Err(BrowserError::Internal(format!(
                    "CDP WebSocket connection closed ({method})"
                )));
            }
            pending.insert(id, tx);
        }

        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            payload["sessionId"] = Value::String(sid.to_string());
        }

        {
            let mut sink = self.sink.lock().await;
            sink.send(Message::Text(payload.to_string().into()))
                .await
                .map_err(|e| BrowserError::Internal(format!("CDP send failed ({method}): {e}")))?;
        }

        tokio::time::timeout(self.timeout, rx)
            .await
            .map_err(|_| BrowserError::Internal(format!("CDP call timed out: {method}")))?
            .map_err(|_| BrowserError::Internal(format!("CDP response channel closed: {method}")))?
    }

    pub async fn close(&self) {
        let _ = self.sink.lock().await.close().await;
        self.reader_handle.abort();
    }
}

/// Parse one CDP message. Lone UTF-16 surrogates from page strings (e.g. a truncated
/// emoji in the DOM) can arrive escaped as `\uD83D` without a pair, which serde_json
/// rejects; such a reply is retried with them replaced by U+FFFD instead of being
/// dropped (which would leave its caller waiting for the call timeout).
fn parse_cdp_message(txt: &str) -> Option<Value> {
    match serde_json::from_str::<Value>(txt) {
        Ok(v) => Some(v),
        Err(_) => serde_json::from_str(&replace_lone_surrogates(txt)?).ok(),
    }
}

/// `txt` with every `\uXXXX` escape of an unpaired surrogate replaced by `\uFFFD`,
/// or `None` if it has none.
fn replace_lone_surrogates(txt: &str) -> Option<String> {
    fn hex4(b: &[u8]) -> Option<u16> {
        let s = std::str::from_utf8(b.get(..4)?).ok()?;
        u16::from_str_radix(s, 16).ok()
    }
    let b = txt.as_bytes();
    let mut out = String::new();
    let (mut i, mut copied, mut changed) = (0, 0, false);
    while i < b.len() {
        if b[i] != b'\\' {
            i += 1;
            continue;
        }
        if b.get(i + 1) != Some(&b'u') {
            i += 2; // any other escape, including `\\`
            continue;
        }
        let Some(cu) = hex4(&b[i + 2..]) else {
            i += 2;
            continue;
        };
        let paired = (0xD800..0xDC00).contains(&cu)
            && b.get(i + 6) == Some(&b'\\')
            && b.get(i + 7) == Some(&b'u')
            && hex4(&b[(i + 8).min(b.len())..]).is_some_and(|lo| (0xDC00..0xE000).contains(&lo));
        if paired {
            i += 12;
        } else if (0xD800..0xE000).contains(&cu) {
            out.push_str(&txt[copied..i]);
            out.push_str("\\uFFFD");
            i += 6;
            copied = i;
            changed = true;
        } else {
            i += 6;
        }
    }
    changed.then(|| {
        out.push_str(&txt[copied..]);
        out
    })
}

/// Largest CDP message (and frame) accepted. An oversized message is a protocol error
/// that ends the whole connection, so this sits well above the largest reply browserd
/// asks for: a screenshot is bounded to `MAX_CAPTURE_PIXELS` device pixels (PNG worst
/// case ~43 MiB of base64). Chromium sends each message as a single frame, so the frame
/// limit must match (tungstenite's default of 16 MiB would not). The launcher's CDP
/// proxy uses the same limits on both of its hops.
pub const CDP_MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

fn cdp_ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(CDP_MAX_MESSAGE_BYTES))
        .max_frame_size(Some(CDP_MAX_MESSAGE_BYTES))
}

async fn resolve_cdp_ws_url(endpoint: &str, timeout: Duration) -> Result<String> {
    if endpoint.starts_with("ws://") || endpoint.starts_with("wss://") {
        return Ok(endpoint.to_string());
    }
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        let base = endpoint.trim_end_matches('/');
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        if let Ok(resp) = client.get(format!("{base}/json/version")).send().await {
            if let Ok(v) = resp.json::<Value>().await {
                if let Some(ws) = v.get("webSocketDebuggerUrl").and_then(|s| s.as_str()) {
                    return Ok(ws.to_string());
                }
            }
        }
        // Fallback: convert http(s):// to ws(s)://
        return Ok(endpoint
            .replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1));
    }
    Err(BrowserError::Config(format!(
        "invalid CDP endpoint '{endpoint}': expected ws://, wss://, http://, or https://"
    )))
}

struct ManagedProcess {
    child: Option<Child>,
    ws_url: Option<String>,
    last_used: Instant,
    active_sessions: usize,
}

/// Manages on-demand spawning and idle auto-reaping of the Tier-1 Lightpanda process.
/// Guarantees 0 MB RAM at idle when using local spawning, or connects directly to a
/// configured remote/Docker CDP endpoint (`config.lightpanda.cdp_endpoint`).
pub struct LightpandaProcessManager {
    config: LightpandaConfig,
    state: Mutex<ManagedProcess>,
}

impl LightpandaProcessManager {
    pub fn new(config: LightpandaConfig) -> Self {
        Self {
            config,
            state: Mutex::new(ManagedProcess {
                child: None,
                ws_url: None,
                last_used: Instant::now(),
                active_sessions: 0,
            }),
        }
    }

    /// Acquire a CDP WebSocket endpoint, spawning `lightpanda serve` on demand if needed.
    pub async fn acquire_endpoint(&self) -> Result<String> {
        let mut guard = self.state.lock().await;
        guard.last_used = Instant::now();

        if let Some(ref remote) = self.config.cdp_endpoint {
            guard.active_sessions += 1;
            return Ok(remote.clone());
        }

        // Reuse existing local process if still alive
        if let Some(ref mut child) = guard.child {
            match child.try_wait() {
                Ok(None) => {
                    if let Some(url) = guard.ws_url.clone() {
                        guard.active_sessions += 1;
                        return Ok(url);
                    }
                }
                _ => {
                    guard.child = None;
                    guard.ws_url = None;
                }
            }
        }

        // Pick a free ephemeral port on 127.0.0.1
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
                BrowserError::Internal(format!("failed to bind ephemeral port: {e}"))
            })?;
            listener
                .local_addr()
                .map_err(|e| BrowserError::Internal(format!("local_addr failed: {e}")))?
                .port()
        };

        let mut cmd = Command::new(&self.config.binary);
        cmd.args(["serve", "--host", "127.0.0.1", "--port", &port.to_string()])
            .args(&self.config.extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let child = cmd.spawn().map_err(|e| {
            BrowserError::Internal(format!(
                "failed to spawn Lightpanda binary '{}': {e} (install lightpanda or set [lightpanda].cdp_endpoint)",
                self.config.binary
            ))
        })?;

        let addr = format!("127.0.0.1:{port}");
        let deadline = Instant::now() + Duration::from_millis(self.config.startup_timeout_ms);
        let mut ready = false;
        while Instant::now() < deadline {
            if TcpStream::connect(&addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        if !ready {
            let mut c = child;
            let _ = c.kill().await;
            return Err(BrowserError::Internal(format!(
                "Lightpanda failed to listen on {addr} within {} ms",
                self.config.startup_timeout_ms
            )));
        }

        let ws_url = format!("ws://{addr}");
        guard.child = Some(child);
        guard.ws_url = Some(ws_url.clone());
        guard.active_sessions += 1;
        guard.last_used = Instant::now();
        tracing::info!("spawned Lightpanda on demand at {ws_url}");
        Ok(ws_url)
    }

    pub async fn touch(&self) {
        let mut guard = self.state.lock().await;
        guard.last_used = Instant::now();
    }

    pub async fn release_session(&self) {
        let mut guard = self.state.lock().await;
        guard.active_sessions = guard.active_sessions.saturating_sub(1);
        guard.last_used = Instant::now();
    }

    /// Reap an idle spawned Lightpanda process if no sessions are active and idle_timeout_secs has elapsed.
    /// Returns `true` if a process was reaped.
    pub async fn reap_if_idle(&self) -> bool {
        let mut guard = self.state.lock().await;
        if guard.active_sessions > 0 || guard.child.is_none() {
            return false;
        }
        let idle_limit = Duration::from_secs(self.config.idle_timeout_secs);
        if guard.last_used.elapsed() < idle_limit {
            return false;
        }
        if let Some(mut child) = guard.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        guard.ws_url = None;
        tracing::info!("reaped idle Lightpanda process (0 MB idle RAM)");
        true
    }

    pub async fn has_running_process(&self) -> bool {
        let mut guard = self.state.lock().await;
        if let Some(ref mut child) = guard.child {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }

    pub async fn status_summary(&self) -> Value {
        let mut guard = self.state.lock().await;
        let running = if let Some(ref mut child) = guard.child {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        };
        let mode = if self.config.cdp_endpoint.is_some() {
            "remote"
        } else {
            "local"
        };
        json!({
            "mode": mode,
            "running": running,
            "active_sessions": guard.active_sessions,
        })
    }

    pub async fn force_kill(&self) {
        let mut guard = self.state.lock().await;
        if let Some(mut child) = guard.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        guard.ws_url = None;
        guard.active_sessions = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lone_surrogates_are_replaced_paired_ones_and_other_escapes_kept() {
        let raw = r#"{"id":1,"result":{"v":"a\uD83D b \uDE00 \uD83D\uDE00 \\uD800 \n \u00e9"}}"#;
        assert!(serde_json::from_str::<Value>(raw).is_err());
        let v = parse_cdp_message(raw).unwrap();
        assert_eq!(
            v["result"]["v"],
            "a\u{FFFD} b \u{FFFD} \u{1F600} \\uD800 \n \u{e9}"
        );
        assert!(replace_lone_surrogates(r#"{"v":"\uD83D\uDE00 \\uDC00"}"#).is_none());
        // Truncated escapes never panic.
        for tail in [
            r#"\uD83D"#,
            r#"\uD83D\u"#,
            r#"\uD83D\uDE"#,
            r#"\u12"#,
            r#"\"#,
        ] {
            let _ = replace_lone_surrogates(tail);
        }
    }
}
