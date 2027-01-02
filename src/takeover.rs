use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::sync::Mutex;

use crate::auth::{constant_time_eq, encode_hex, sha256_bytes};
use crate::error::{BrowserError, Result};

/// Cookie name used to bind a claimed takeover page to its single browser tab.
pub const TAKEOVER_CLAIM_COOKIE: &str = "browserd_takeover_claim";

/// Maximum number of closed-token tombstones retained to return `410 Gone` instead of `404`.
const MAX_TOMBSTONES: usize = 1024;

/// Maximum age of closed-token tombstones.
const TOMBSTONE_TTL: Duration = Duration::from_secs(3600);

/// Generate a 256-bit cryptographically random hex token (64 lowercase hex chars).
fn random_token_hex() -> String {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    encode_hex(&raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeoverPhase {
    /// Issued via MCP / admin API; takeover page not opened yet.
    Pending,
    /// Takeover page opened and claimed by one browser (claim cookie issued); WS not yet upgraded.
    Claimed,
    /// WebSocket bridge is currently active.
    Connected,
}

#[derive(Debug, Clone)]
pub struct TakeoverHandle {
    pub token_hash: [u8; 32],
    pub session_id: String,
    pub launcher_session_id: String,
}

/// Active WebSocket proxy lease for a claimed takeover session.
/// When a newer WS reconnects with the matching claim cookie (or when the session ends),
/// `cancel_rx` resolves so the stale proxy task shuts down immediately.
pub struct TakeoverWsLease {
    pub handle: TakeoverHandle,
    pub conn_id: u64,
    pub cancel_rx: tokio::sync::oneshot::Receiver<()>,
}

#[derive(Debug, Clone)]
pub struct TakeoverIssued {
    /// Raw 256-bit token — returned ONCE to the caller and NEVER logged or stored in plaintext.
    pub token: String,
    pub session_id: String,
    pub launcher_session_id: String,
    pub idle_timeout_secs: u64,
    pub max_ttl_secs: u64,
}

#[derive(Debug)]
pub enum TakeoverLookupError {
    NotFound,
    Gone(&'static str),
}

struct TakeoverEntry {
    token_hash: [u8; 32],
    session_id: String,
    launcher_session_id: String,
    created_at: Instant,
    last_activity: Instant,
    idle_timeout: Duration,
    max_ttl: Duration,
    phase: TakeoverPhase,
    /// Hash of the random claim nonce sent in the `HttpOnly` cookie on first page claim.
    claim_nonce_hash: Option<[u8; 32]>,
    /// Active WS proxy cancellation channel + monotonic connection id.
    ws_cancel: Option<(u64, tokio::sync::oneshot::Sender<()>)>,
    next_ws_conn_id: u64,
}

impl TakeoverEntry {
    fn expiry_reason(&self) -> Option<&'static str> {
        if self.created_at.elapsed() >= self.max_ttl {
            Some("takeover token expired (max TTL reached)")
        } else if self.last_activity.elapsed() >= self.idle_timeout {
            Some("takeover token expired (idle timeout)")
        } else {
            None
        }
    }
}

struct Inner {
    /// Active takeover entries keyed by SHA-256 of the raw token.
    entries: HashMap<[u8; 32], TakeoverEntry>,
    /// Index from `browserd` session_id -> active token_hash.
    by_session: HashMap<String, [u8; 32]>,
    /// Recently closed/expired token hashes -> close timestamp (returns `410 Gone`).
    tombstones: HashMap<[u8; 32], Instant>,
    tombstone_order: VecDeque<([u8; 32], Instant)>,
}

impl Inner {
    fn record_tombstone(&mut self, token_hash: [u8; 32]) {
        let now = Instant::now();
        self.tombstones.insert(token_hash, now);
        self.tombstone_order.push_back((token_hash, now));
        while self.tombstone_order.len() > MAX_TOMBSTONES {
            if let Some((old_hash, old_ts)) = self.tombstone_order.pop_front() {
                if self.tombstones.get(&old_hash) == Some(&old_ts) {
                    self.tombstones.remove(&old_hash);
                }
            }
        }
    }

    fn prune_tombstones(&mut self) {
        while let Some((h, ts)) = self.tombstone_order.front().copied() {
            if ts.elapsed() >= TOMBSTONE_TTL {
                self.tombstone_order.pop_front();
                if self.tombstones.get(&h) == Some(&ts) {
                    self.tombstones.remove(&h);
                }
            } else {
                break;
            }
        }
    }

    fn remove_entry(&mut self, token_hash: &[u8; 32]) -> Option<TakeoverHandle> {
        let entry = self.entries.remove(token_hash)?;
        if self.by_session.get(&entry.session_id) == Some(token_hash) {
            self.by_session.remove(&entry.session_id);
        }
        self.record_tombstone(entry.token_hash);
        Some(TakeoverHandle {
            token_hash: entry.token_hash,
            session_id: entry.session_id,
            launcher_session_id: entry.launcher_session_id,
        })
    }

    fn lookup_hash(&self, raw_token: &str) -> Option<[u8; 32]> {
        if raw_token.len() != 64 || !raw_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let presented = sha256_bytes(raw_token);
        for k in self.entries.keys() {
            if constant_time_eq(k, &presented) {
                return Some(*k);
            }
        }
        None
    }

    fn is_tombstoned(&self, raw_token: &str) -> bool {
        if raw_token.len() != 64 || !raw_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let presented = sha256_bytes(raw_token);
        let mut found = false;
        for k in self.tombstones.keys() {
            if constant_time_eq(k, &presented) {
                found = true;
            }
        }
        found
    }
}

/// Manages single-use short-lived noVNC takeover tokens across sessions.
/// Never logs or persists raw token values.
pub struct TakeoverManager {
    inner: Mutex<Inner>,
    idle_timeout: Duration,
    max_ttl: Duration,
}

impl TakeoverManager {
    pub fn new(idle_timeout: Duration, max_ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                by_session: HashMap::new(),
                tombstones: HashMap::new(),
                tombstone_order: VecDeque::new(),
            }),
            idle_timeout,
            max_ttl,
        }
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn max_ttl(&self) -> Duration {
        self.max_ttl
    }

    /// Issue a new single-use takeover token for `session_id`.
    /// Replaces any prior active token for the same session.
    /// Returns `(TakeoverIssued, Option<replaced_handle>)`.
    pub async fn issue(
        &self,
        session_id: String,
        launcher_session_id: String,
    ) -> (TakeoverIssued, Option<TakeoverHandle>) {
        let token = random_token_hex();
        let token_hash = sha256_bytes(&token);
        let now = Instant::now();

        let mut inner = self.inner.lock().await;
        inner.prune_tombstones();
        let replaced = inner
            .by_session
            .remove(&session_id)
            .and_then(|old_hash| inner.remove_entry(&old_hash));

        inner.by_session.insert(session_id.clone(), token_hash);
        inner.entries.insert(
            token_hash,
            TakeoverEntry {
                token_hash,
                session_id: session_id.clone(),
                launcher_session_id: launcher_session_id.clone(),
                created_at: now,
                last_activity: now,
                idle_timeout: self.idle_timeout,
                max_ttl: self.max_ttl,
                phase: TakeoverPhase::Pending,
                claim_nonce_hash: None,
                ws_cancel: None,
                next_ws_conn_id: 1,
            },
        );

        (
            TakeoverIssued {
                token,
                session_id,
                launcher_session_id,
                idle_timeout_secs: self.idle_timeout.as_secs(),
                max_ttl_secs: self.max_ttl.as_secs(),
            },
            replaced,
        )
    }

    /// Claim a `Pending` takeover page on first `GET /takeover/<token>/`, returning `Ok(Some(nonce))`
    /// (to set in an `HttpOnly; SameSite=Strict` cookie).
    ///
    /// If the takeover is still active (`Claimed` or `Connected`) and the request presents the
    /// valid matching claim cookie, allows reloading the takeover page (`Ok(None)`, preserving the
    /// existing cookie) — essential for iOS Safari which suspends/reloads tabs when switching apps.
    /// Any request without the matching claim cookie is rejected with `410 Gone`.
    pub async fn claim_page(
        &self,
        raw_token: &str,
        claim_nonce: Option<&str>,
    ) -> std::result::Result<Option<String>, TakeoverLookupError> {
        let mut inner = self.inner.lock().await;
        inner.prune_tombstones();
        let Some(hash) = inner.lookup_hash(raw_token) else {
            return if inner.is_tombstoned(raw_token) {
                Err(TakeoverLookupError::Gone(
                    "takeover link already used or expired",
                ))
            } else {
                Err(TakeoverLookupError::NotFound)
            };
        };

        let expired = inner.entries.get(&hash).and_then(|e| e.expiry_reason());
        if let Some(reason) = expired {
            inner.remove_entry(&hash);
            return Err(TakeoverLookupError::Gone(reason));
        }

        let entry = inner.entries.get_mut(&hash).unwrap();
        match entry.phase {
            TakeoverPhase::Pending => {
                let nonce = random_token_hex();
                entry.claim_nonce_hash = Some(sha256_bytes(&nonce));
                entry.phase = TakeoverPhase::Claimed;
                entry.last_activity = Instant::now();
                Ok(Some(nonce))
            }
            TakeoverPhase::Claimed | TakeoverPhase::Connected => {
                let Some(expected_hash) = entry.claim_nonce_hash else {
                    return Err(TakeoverLookupError::Gone(
                        "takeover link has already been claimed",
                    ));
                };
                let matches = claim_nonce
                    .map(|n| constant_time_eq(&sha256_bytes(n), &expected_hash))
                    .unwrap_or(false);
                if !matches {
                    return Err(TakeoverLookupError::Gone(
                        "takeover link has already been claimed",
                    ));
                }
                entry.last_activity = Instant::now();
                Ok(None)
            }
        }
    }

    /// Verify that `raw_token` is active and (once claimed) matches `claim_nonce`.
    /// Used for serving noVNC static assets under `/takeover/<token>/novnc/...`.
    pub async fn verify_asset_access(
        &self,
        raw_token: &str,
        claim_nonce: Option<&str>,
    ) -> std::result::Result<(), TakeoverLookupError> {
        let mut inner = self.inner.lock().await;
        inner.prune_tombstones();
        let Some(hash) = inner.lookup_hash(raw_token) else {
            return if inner.is_tombstoned(raw_token) {
                Err(TakeoverLookupError::Gone("takeover link expired or closed"))
            } else {
                Err(TakeoverLookupError::NotFound)
            };
        };
        let expired = inner.entries.get(&hash).and_then(|e| e.expiry_reason());
        if let Some(reason) = expired {
            inner.remove_entry(&hash);
            return Err(TakeoverLookupError::Gone(reason));
        }
        let entry = inner.entries.get(&hash).unwrap();
        if let Some(expected_hash) = entry.claim_nonce_hash {
            let matches = claim_nonce
                .map(|n| constant_time_eq(&sha256_bytes(n), &expected_hash))
                .unwrap_or(false);
            if !matches {
                return Err(TakeoverLookupError::Gone(
                    "takeover session claimed by another client",
                ));
            }
        }
        Ok(())
    }

    /// Transition a claimed takeover token to `Connected` for `/takeover/<token>/ws`.
    ///
    /// If already `Connected` AND the request presents the valid matching claim cookie,
    /// cancels/replaces the stale prior WebSocket connection so iOS Safari can seamlessly
    /// reconnect after app-switching. Any request without the matching claim cookie is
    /// rejected with `410 Gone`.
    pub async fn claim_ws(
        &self,
        raw_token: &str,
        claim_nonce: Option<&str>,
    ) -> std::result::Result<TakeoverWsLease, TakeoverLookupError> {
        let mut inner = self.inner.lock().await;
        inner.prune_tombstones();
        let Some(hash) = inner.lookup_hash(raw_token) else {
            return if inner.is_tombstoned(raw_token) {
                Err(TakeoverLookupError::Gone("takeover link expired or closed"))
            } else {
                Err(TakeoverLookupError::NotFound)
            };
        };
        let expired = inner.entries.get(&hash).and_then(|e| e.expiry_reason());
        if let Some(reason) = expired {
            inner.remove_entry(&hash);
            return Err(TakeoverLookupError::Gone(reason));
        }

        let entry = inner.entries.get_mut(&hash).unwrap();
        match entry.phase {
            TakeoverPhase::Pending => {
                return Err(TakeoverLookupError::Gone(
                    "takeover page must be claimed before opening WebSocket",
                ));
            }
            TakeoverPhase::Claimed | TakeoverPhase::Connected => {
                let Some(expected_hash) = entry.claim_nonce_hash else {
                    return Err(TakeoverLookupError::Gone(
                        "takeover session missing claim nonce",
                    ));
                };
                let matches = claim_nonce
                    .map(|n| constant_time_eq(&sha256_bytes(n), &expected_hash))
                    .unwrap_or(false);
                if !matches {
                    return Err(TakeoverLookupError::Gone(
                        "takeover session claimed by another client",
                    ));
                }
            }
        }

        // Cancel any stale prior WebSocket connection for this same claimed session.
        if let Some((_old_id, old_tx)) = entry.ws_cancel.take() {
            let _ = old_tx.send(());
        }
        let conn_id = entry.next_ws_conn_id;
        entry.next_ws_conn_id = entry.next_ws_conn_id.saturating_add(1);
        let (tx, rx) = tokio::sync::oneshot::channel();
        entry.ws_cancel = Some((conn_id, tx));
        entry.phase = TakeoverPhase::Connected;
        entry.last_activity = Instant::now();
        Ok(TakeoverWsLease {
            handle: TakeoverHandle {
                token_hash: entry.token_hash,
                session_id: entry.session_id.clone(),
                launcher_session_id: entry.launcher_session_id.clone(),
            },
            conn_id,
            cancel_rx: rx,
        })
    }

    /// Release a WebSocket lease when its proxy task exits.
    /// Keeps the takeover entry active in `Claimed` phase so the same browser with its valid
    /// claim cookie can reload and reconnect until `POST /done` or idle/max TTL expiry.
    /// No-op if a newer WebSocket connection has already replaced `conn_id`.
    pub async fn release_ws(&self, token_hash: &[u8; 32], conn_id: u64) {
        let mut inner = self.inner.lock().await;
        let Some(entry) = inner.entries.get_mut(token_hash) else {
            return;
        };
        if entry.ws_cancel.as_ref().map(|(id, _)| *id) == Some(conn_id) {
            entry.ws_cancel = None;
            if entry.phase == TakeoverPhase::Connected {
                entry.phase = TakeoverPhase::Claimed;
            }
            entry.last_activity = Instant::now();
        }
    }

    /// Record human activity on an active takeover (resets idle timeout).
    pub async fn touch(&self, token_hash: &[u8; 32]) {
        let mut inner = self.inner.lock().await;
        if let Some(entry) = inner.entries.get_mut(token_hash) {
            entry.last_activity = Instant::now();
        }
    }

    /// Complete/invalidate a takeover by raw token (e.g. `POST /takeover/<token>/done`).
    /// If already claimed with a claim nonce cookie, enforces cookie match unless `is_admin`.
    pub async fn finish_by_token(
        &self,
        raw_token: &str,
        claim_nonce: Option<&str>,
        is_admin: bool,
    ) -> std::result::Result<TakeoverHandle, TakeoverLookupError> {
        let mut inner = self.inner.lock().await;
        inner.prune_tombstones();
        let Some(hash) = inner.lookup_hash(raw_token) else {
            return if inner.is_tombstoned(raw_token) {
                Err(TakeoverLookupError::Gone("takeover already ended"))
            } else {
                Err(TakeoverLookupError::NotFound)
            };
        };
        if !is_admin {
            if let Some(expected_hash) = inner.entries.get(&hash).and_then(|e| e.claim_nonce_hash) {
                let matches = claim_nonce
                    .map(|n| constant_time_eq(&sha256_bytes(n), &expected_hash))
                    .unwrap_or(false);
                if !matches {
                    return Err(TakeoverLookupError::Gone(
                        "takeover session claimed by another client",
                    ));
                }
            }
        }
        inner
            .remove_entry(&hash)
            .ok_or(TakeoverLookupError::NotFound)
    }

    /// End a specific takeover handle only if it is still the active entry (e.g. on WS close).
    pub async fn finish_by_hash(&self, token_hash: &[u8; 32]) -> Option<TakeoverHandle> {
        let mut inner = self.inner.lock().await;
        inner.remove_entry(token_hash)
    }

    /// Cancel any active takeover for `session_id` (e.g. on session close/reap).
    pub async fn cancel_for_session(&self, session_id: &str) -> Option<TakeoverHandle> {
        let mut inner = self.inner.lock().await;
        let hash = inner.by_session.remove(session_id)?;
        inner.remove_entry(&hash)
    }

    /// Return true if a non-expired human takeover is currently active for `session_id`.
    pub async fn is_active(&self, session_id: &str) -> bool {
        let mut inner = self.inner.lock().await;
        let Some(&hash) = inner.by_session.get(session_id) else {
            return false;
        };
        if let Some(entry) = inner.entries.get(&hash) {
            if entry.expiry_reason().is_some() {
                inner.remove_entry(&hash);
                return false;
            }
            return true;
        }
        inner.by_session.remove(session_id);
        false
    }

    /// Fail agent CDP actions with `409 Conflict` (`TAKEOVER_ACTIVE`) while a human
    /// takeover is active on `session_id`. Expired entries are returned in the error path
    /// via `reap_expired`.
    pub async fn ensure_not_active(&self, session_id: &str) -> Result<()> {
        let mut inner = self.inner.lock().await;
        let Some(&hash) = inner.by_session.get(session_id) else {
            return Ok(());
        };
        if let Some(entry) = inner.entries.get(&hash) {
            if entry.expiry_reason().is_some() {
                inner.remove_entry(&hash);
                return Ok(());
            }
            return Err(BrowserError::Conflict(
                "TAKEOVER_ACTIVE: human takeover is currently active on this session; \
                 wait until the human finishes and clicks Done"
                    .to_string(),
            ));
        }
        inner.by_session.remove(session_id);
        Ok(())
    }

    /// Reap all takeovers that have exceeded idle timeout or max TTL.
    pub async fn reap_expired(&self) -> Vec<TakeoverHandle> {
        let mut inner = self.inner.lock().await;
        inner.prune_tombstones();
        let expired: Vec<[u8; 32]> = inner
            .entries
            .iter()
            .filter_map(|(h, e)| e.expiry_reason().map(|_| *h))
            .collect();
        expired
            .into_iter()
            .filter_map(|h| inner.remove_entry(&h))
            .collect()
    }
}

/// Extract the `browserd_takeover_claim` cookie value from a `Cookie` header.
pub fn extract_claim_cookie(cookie_header: Option<&str>) -> Option<String> {
    let raw = cookie_header?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix(&format!("{TAKEOVER_CLAIM_COOKIE}=")) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Build the embedded takeover HTML page served at `GET /takeover/<token>/`.
/// Uses relative URLs (`./novnc/core/rfb.js`, `./ws`, `./done`) so it works identically
/// on direct `:8420` and behind Caddy TLS reverse proxy on `browserd.lan.tthh.ca`.
/// Designed for both desktop and mobile (iPhone Safari) with safe-area padding, `100dvh`,
/// Keyboard toggle, Paste drawer/fallback, and a 44px+ "Done — Resume Agent" button.
pub fn takeover_page_html() -> &'static str {
    r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover" />
<meta name="referrer" content="no-referrer" />
<title>browserd — Human Takeover</title>
<style>
  :root {
    --bg: #0d1117;
    --bar: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --ok: #3fb950;
    --warn: #d29922;
    --danger: #f85149;
    --accent: #58a6ff;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    height: 100vh;
    height: 100dvh;
    width: 100%;
    overflow: hidden;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    display: flex;
    flex-direction: column;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: max(8px, env(safe-area-inset-top)) max(10px, env(safe-area-inset-right)) 8px max(10px, env(safe-area-inset-left));
    background: var(--bar);
    border-bottom: 1px solid var(--border);
    flex: 0 0 auto;
    flex-wrap: wrap;
  }
  .left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .title {
    font-size: 0.92rem;
    font-weight: 700;
    white-space: nowrap;
  }
  .badge {
    padding: 3px 8px;
    border-radius: 999px;
    font-size: 0.72rem;
    border: 1px solid var(--border);
    background: #21262d;
    color: var(--muted);
    white-space: nowrap;
  }
  .badge.ok { border-color: var(--ok); color: var(--ok); }
  .badge.warn { border-color: var(--warn); color: var(--warn); }
  .badge.err { border-color: var(--danger); color: var(--danger); }
  .controls {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  button.ctrl {
    min-height: 44px;
    min-width: 44px;
    padding: 0 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: #21262d;
    color: var(--text);
    font-weight: 600;
    font-size: 0.86rem;
    cursor: pointer;
    touch-action: manipulation;
    -webkit-tap-highlight-color: transparent;
  }
  button.ctrl.active {
    border-color: var(--accent);
    color: var(--accent);
  }
  button.ctrl:disabled { opacity: 0.5; cursor: not-allowed; }
  button.done {
    min-height: 44px;
    padding: 0 14px;
    border-radius: 8px;
    border: 1px solid #2ea043;
    background: #238636;
    color: #fff;
    font-weight: 700;
    font-size: 0.88rem;
    cursor: pointer;
    touch-action: manipulation;
    -webkit-tap-highlight-color: transparent;
    white-space: nowrap;
  }
  button.done:hover { background: #2ea043; }
  button.done:disabled { opacity: 0.55; cursor: not-allowed; }
  #pasteDrawer {
    display: none;
    gap: 6px;
    align-items: center;
    padding: 8px max(10px, env(safe-area-inset-right)) 8px max(10px, env(safe-area-inset-left));
    background: #161b22;
    border-bottom: 1px solid var(--border);
    flex: 0 0 auto;
  }
  #pasteDrawer.open { display: flex; }
  #pasteInput {
    flex: 1;
    min-height: 44px;
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 16px; /* prevents iOS Safari auto-zoom on focus */
  }
  #kbdInput {
    position: fixed;
    left: -9999px;
    top: 0;
    width: 1px;
    height: 1px;
    opacity: 0;
    font-size: 16px;
    border: 0;
    padding: 0;
    background: transparent;
    color: transparent;
  }
  #screen {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
    background: #000;
    position: relative;
    padding-bottom: env(safe-area-inset-bottom);
  }
  #banner {
    display: none;
    position: absolute;
    inset: 0;
    background: rgba(13,17,23,0.92);
    align-items: center;
    justify-content: center;
    flex-direction: column;
    gap: 10px;
    text-align: center;
    padding: 24px;
    z-index: 10;
  }
  #banner.show { display: flex; }
  .hint { font-size: 0.85rem; color: var(--muted); }
</style>
</head>
<body>
<header>
  <div class="left">
    <span class="title">Takeover</span>
    <span id="status" class="badge warn">connecting…</span>
  </div>
  <div class="controls">
    <button id="kbdBtn" class="ctrl" type="button" aria-label="Toggle keyboard">Keyboard</button>
    <button id="pasteBtn" class="ctrl" type="button" aria-label="Paste text">Paste</button>
    <button id="doneBtn" class="done" type="button">Done — Resume Agent</button>
  </div>
</header>
<div id="pasteDrawer" role="region" aria-label="Paste text into remote browser">
  <input id="pasteInput" type="text" placeholder="Paste code or text to type…" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" />
  <button id="pasteSendBtn" class="ctrl" type="button">Send</button>
  <button id="pasteCloseBtn" class="ctrl" type="button" aria-label="Close paste box">Close</button>
</div>
<input id="kbdInput" type="text" inputmode="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" aria-label="Remote keyboard input" />
<div id="screen">
  <div id="banner">
    <h2 id="bannerTitle" style="margin:0">Session ended</h2>
    <p id="bannerMsg" class="hint" style="margin:0">You can close this tab now.</p>
  </div>
</div>
<script type="module">
  import RFB from './novnc/core/rfb.js';

  const statusEl = document.getElementById('status');
  const doneBtn = document.getElementById('doneBtn');
  const kbdBtn = document.getElementById('kbdBtn');
  const kbdInput = document.getElementById('kbdInput');
  const pasteBtn = document.getElementById('pasteBtn');
  const pasteDrawer = document.getElementById('pasteDrawer');
  const pasteInput = document.getElementById('pasteInput');
  const pasteSendBtn = document.getElementById('pasteSendBtn');
  const pasteCloseBtn = document.getElementById('pasteCloseBtn');
  const banner = document.getElementById('banner');
  const bannerTitle = document.getElementById('bannerTitle');
  const bannerMsg = document.getElementById('bannerMsg');
  let finished = false;
  let rfb = null;

  function setStatus(text, cls) {
    statusEl.textContent = text;
    statusEl.className = 'badge ' + cls;
  }

  function showEnded(title, msg) {
    finished = true;
    doneBtn.disabled = true;
    kbdBtn.disabled = true;
    pasteBtn.disabled = true;
    pasteDrawer.classList.remove('open');
    bannerTitle.textContent = title;
    bannerMsg.textContent = msg;
    banner.classList.add('show');
  }

  function charToKeysym(ch) {
    const code = ch.codePointAt(0);
    if (ch === '\n' || ch === '\r') return 0xFF0D; // Return
    if (ch === '\t') return 0xFF09; // Tab
    if (code >= 0x20 && code <= 0x7E) return code;
    if (code >= 0xA0 && code <= 0xFF) return code;
    return 0x01000000 | code; // Unicode keysym
  }

  function sendTextAsKeys(text) {
    if (!rfb || !text) return;
    try {
      rfb.clipboardPasteFrom(text);
    } catch (_) {}
    for (const ch of text) {
      const ks = charToKeysym(ch);
      rfb.sendKey(ks, null, true);
      rfb.sendKey(ks, null, false);
    }
  }

  const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const basePath = location.pathname.endsWith('/') ? location.pathname : location.pathname + '/';
  const wsUrl = wsProto + '//' + location.host + basePath + 'ws';

  try {
    rfb = new RFB(document.getElementById('screen'), wsUrl, {
      wsProtocols: ['binary'],
    });
    rfb.scaleViewport = true;
    rfb.resizeSession = false;
    rfb.clipViewport = true;
    rfb.dragViewport = false;
    rfb.addEventListener('connect', () => setStatus('connected', 'ok'));
    rfb.addEventListener('disconnect', (ev) => {
      if (finished) return;
      if (ev.detail && ev.detail.clean) {
        setStatus('disconnected', 'warn');
        showEnded('Control returned', 'The remote viewer closed. You can close this tab.');
      } else {
        setStatus('disconnected', 'err');
        showEnded('Connection lost', 'The takeover link has expired or disconnected.');
      }
    });
  } catch (e) {
    setStatus('error', 'err');
    showEnded('Unable to start viewer', String(e));
  }

  // Mobile soft-keyboard toggle: focuses a hidden 16px input to avoid iOS zoom.
  kbdBtn.addEventListener('click', () => {
    if (finished) return;
    const focused = document.activeElement === kbdInput;
    if (focused) {
      kbdInput.blur();
      kbdBtn.classList.remove('active');
    } else {
      pasteDrawer.classList.remove('open');
      kbdInput.value = '';
      kbdInput.focus();
      kbdBtn.classList.add('active');
    }
  });
  kbdInput.addEventListener('blur', () => kbdBtn.classList.remove('active'));
  kbdInput.addEventListener('keydown', (ev) => {
    if (!rfb || finished) return;
    if (ev.key === 'Backspace') {
      ev.preventDefault();
      rfb.sendKey(0xFF08, 'Backspace', true);
      rfb.sendKey(0xFF08, 'Backspace', false);
    } else if (ev.key === 'Enter') {
      ev.preventDefault();
      rfb.sendKey(0xFF0D, 'Enter', true);
      rfb.sendKey(0xFF0D, 'Enter', false);
    } else if (ev.key === 'Tab') {
      ev.preventDefault();
      rfb.sendKey(0xFF09, 'Tab', true);
      rfb.sendKey(0xFF09, 'Tab', false);
    } else if (ev.key === 'Escape') {
      ev.preventDefault();
      rfb.sendKey(0xFF1B, 'Escape', true);
      rfb.sendKey(0xFF1B, 'Escape', false);
    }
  });
  kbdInput.addEventListener('input', () => {
    if (!rfb || finished) return;
    const val = kbdInput.value;
    if (val) {
      sendTextAsKeys(val);
      kbdInput.value = '';
    }
  });

  // Paste button: try clipboard API first, fall back to inline drawer on iOS Safari.
  pasteBtn.addEventListener('click', async () => {
    if (finished) return;
    if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
      try {
        const text = await navigator.clipboard.readText();
        if (text) {
          sendTextAsKeys(text);
          setStatus('pasted', 'ok');
          setTimeout(() => { if (!finished) setStatus('connected', 'ok'); }, 1200);
          return;
        }
      } catch (_) {
        // Expected on iOS Safari when clipboard permission prompt is unavailable/denied.
      }
    }
    pasteDrawer.classList.toggle('open');
    if (pasteDrawer.classList.contains('open')) {
      pasteInput.focus();
    }
  });
  pasteSendBtn.addEventListener('click', () => {
    const text = pasteInput.value;
    if (text) {
      sendTextAsKeys(text);
      pasteInput.value = '';
    }
    pasteDrawer.classList.remove('open');
  });
  pasteInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      pasteSendBtn.click();
    }
  });
  pasteCloseBtn.addEventListener('click', () => {
    pasteInput.value = '';
    pasteDrawer.classList.remove('open');
  });

  doneBtn.addEventListener('click', async () => {
    if (finished) return;
    doneBtn.disabled = true;
    setStatus('returning…', 'warn');
    try {
      await fetch(basePath + 'done', { method: 'POST', credentials: 'same-origin' });
    } catch (_) {}
    if (rfb) {
      try { rfb.disconnect(); } catch (_) {}
    }
    setStatus('returned', 'ok');
    showEnded('Control returned to agent', 'You may close this tab now.');
  });
</script>
</body>
</html>
"##
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn single_use_claim_double_claim_and_done_lifecycle() {
        let mgr = TakeoverManager::new(Duration::from_secs(300), Duration::from_secs(900));
        let (issued, replaced) = mgr
            .issue("sess-1".to_string(), "launch-1".to_string())
            .await;
        assert!(replaced.is_none());
        assert_eq!(issued.token.len(), 64);

        // Agent actions are blocked while active.
        let err = mgr.ensure_not_active("sess-1").await.unwrap_err();
        assert!(err.to_string().contains("TAKEOVER_ACTIVE"));
        assert!(mgr.ensure_not_active("other-sess").await.is_ok());

        // Unknown token -> NotFound.
        let unknown = "0".repeat(64);
        assert!(matches!(
            mgr.claim_page(&unknown, None).await,
            Err(TakeoverLookupError::NotFound)
        ));

        // Direct WS upgrade before claiming the page is rejected (must claim first).
        assert!(matches!(
            mgr.claim_ws(&issued.token, None).await,
            Err(TakeoverLookupError::Gone(_))
        ));

        // First page claim succeeds and returns a claim nonce.
        let nonce = mgr.claim_page(&issued.token, None).await.unwrap().unwrap();
        assert_eq!(nonce.len(), 64);

        // Second page claim without cookie (or wrong cookie) is rejected (410 Gone).
        assert!(matches!(
            mgr.claim_page(&issued.token, None).await,
            Err(TakeoverLookupError::Gone(_))
        ));
        assert!(matches!(
            mgr.claim_page(&issued.token, Some("wrong")).await,
            Err(TakeoverLookupError::Gone(_))
        ));

        // Reloading the page with the valid claim cookie succeeds (iOS Safari app-switch).
        assert!(mgr
            .claim_page(&issued.token, Some(&nonce))
            .await
            .unwrap()
            .is_none());

        // Wrong cookie on WS is rejected; right cookie succeeds.
        assert!(matches!(
            mgr.claim_ws(&issued.token, Some("wrong")).await,
            Err(TakeoverLookupError::Gone(_))
        ));
        let mut lease1 = mgr.claim_ws(&issued.token, Some(&nonce)).await.unwrap();
        assert_eq!(lease1.handle.session_id, "sess-1");

        // Reloading page while Connected with valid claim cookie still succeeds.
        assert!(mgr
            .claim_page(&issued.token, Some(&nonce))
            .await
            .unwrap()
            .is_none());

        // Reconnecting WS without cookie or with wrong cookie is rejected (410 Gone).
        assert!(matches!(
            mgr.claim_ws(&issued.token, None).await,
            Err(TakeoverLookupError::Gone(_))
        ));
        assert!(matches!(
            mgr.claim_ws(&issued.token, Some("wrong")).await,
            Err(TakeoverLookupError::Gone(_))
        ));

        // Reconnecting WS with the valid claim cookie cancels the stale connection and succeeds.
        let lease2 = mgr.claim_ws(&issued.token, Some(&nonce)).await.unwrap();
        assert!(lease1.cancel_rx.try_recv().is_ok());

        // Releasing the stale conn_id must not disturb the active lease.
        mgr.release_ws(&lease1.handle.token_hash, lease1.conn_id)
            .await;

        // Finish invalidates token, closes active WS cancel channel, and unblocks agent actions.
        let done = mgr
            .finish_by_token(&issued.token, Some(&nonce), false)
            .await
            .unwrap();
        assert_eq!(done.launcher_session_id, "launch-1");
        assert!(mgr.ensure_not_active("sess-1").await.is_ok());
        drop(lease2.cancel_rx);

        // Reusing finished token returns Gone (410) even WITH the claim cookie.
        assert!(matches!(
            mgr.claim_page(&issued.token, Some(&nonce)).await,
            Err(TakeoverLookupError::Gone(_))
        ));
        assert!(matches!(
            mgr.claim_ws(&issued.token, Some(&nonce)).await,
            Err(TakeoverLookupError::Gone(_))
        ));
    }

    #[tokio::test]
    async fn idle_timeout_and_max_ttl_expire_takeover() {
        let mgr = TakeoverManager::new(Duration::from_millis(40), Duration::from_secs(60));
        let (issued, _) = mgr
            .issue("sess-idle".to_string(), "launch-idle".to_string())
            .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let reaped = mgr.reap_expired().await;
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].session_id, "sess-idle");
        assert!(mgr.ensure_not_active("sess-idle").await.is_ok());
        assert!(matches!(
            mgr.claim_page(&issued.token, None).await,
            Err(TakeoverLookupError::Gone(_))
        ));
    }

    #[test]
    fn extracts_claim_cookie() {
        let hdr = format!("foo=bar; {TAKEOVER_CLAIM_COOKIE}=abc123; baz=qux");
        assert_eq!(extract_claim_cookie(Some(&hdr)).as_deref(), Some("abc123"));
        assert_eq!(extract_claim_cookie(Some("foo=bar")), None);
        assert_eq!(extract_claim_cookie(None), None);
    }
}
