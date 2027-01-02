use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap, Method};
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
    /// How long the link stays valid if nobody opens it.
    pub token_ttl_secs: u64,
    pub idle_timeout_secs: u64,
    pub max_ttl_secs: u64,
}

/// Why a takeover token stopped being valid. Recorded in the tombstone so a later
/// visit to the link can say exactly why it no longer works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeoverEndReason {
    /// Nobody opened the link within the unopened-token TTL.
    TokenExpired,
    /// Claimed, but no human activity within the idle timeout.
    IdleTimeout,
    /// Claimed takeover hit its hard max TTL.
    MaxTtl,
    /// The human clicked Done (or an admin finished it).
    Done,
    /// A newer takeover link was issued for the same session.
    Superseded,
    /// The browserd session was closed by the agent/admin.
    SessionClosed,
    /// The browserd session was reaped (idle timeout, grant expiry/revocation).
    SessionReaped,
}

/// Why a request for an existing (or recently existing) token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeoverGone {
    Ended(TakeoverEndReason),
    /// The link was already opened (claimed) by another browser.
    ClaimedElsewhere,
    /// WebSocket attempted before the page was opened.
    NotClaimed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeoverLookupError {
    NotFound,
    Gone(TakeoverGone),
}

impl TakeoverLookupError {
    /// Coarse category shown to humans: `not_found`, `expired`, `already_used`,
    /// `superseded`, `session_closed` or `not_claimed`.
    pub fn category(&self) -> &'static str {
        use TakeoverEndReason::*;
        match self {
            Self::NotFound => "not_found",
            Self::Gone(TakeoverGone::Ended(TokenExpired | IdleTimeout | MaxTtl)) => "expired",
            Self::Gone(TakeoverGone::Ended(Done) | TakeoverGone::ClaimedElsewhere) => {
                "already_used"
            }
            Self::Gone(TakeoverGone::Ended(Superseded)) => "superseded",
            Self::Gone(TakeoverGone::Ended(SessionClosed | SessionReaped)) => "session_closed",
            Self::Gone(TakeoverGone::NotClaimed) => "not_claimed",
        }
    }

    /// Fine-grained machine-readable reason.
    pub fn reason(&self) -> &'static str {
        use TakeoverEndReason::*;
        match self {
            Self::NotFound => "not_found",
            Self::Gone(TakeoverGone::Ended(TokenExpired)) => "token_ttl",
            Self::Gone(TakeoverGone::Ended(IdleTimeout)) => "idle_timeout",
            Self::Gone(TakeoverGone::Ended(MaxTtl)) => "max_ttl",
            Self::Gone(TakeoverGone::Ended(Done)) => "done",
            Self::Gone(TakeoverGone::Ended(Superseded)) => "superseded",
            Self::Gone(TakeoverGone::Ended(SessionClosed)) => "session_closed",
            Self::Gone(TakeoverGone::Ended(SessionReaped)) => "session_reaped",
            Self::Gone(TakeoverGone::ClaimedElsewhere) => "claimed_elsewhere",
            Self::Gone(TakeoverGone::NotClaimed) => "not_claimed",
        }
    }

    /// Short human-readable explanation (static text; never contains token or session data).
    pub fn message(&self) -> &'static str {
        use TakeoverEndReason::*;
        match self {
            Self::NotFound => {
                "This takeover link was not found. It may be mistyped, or browserd restarted \
                 since the link was issued."
            }
            Self::Gone(TakeoverGone::Ended(TokenExpired)) => {
                "This takeover link expired before it was opened."
            }
            Self::Gone(TakeoverGone::Ended(IdleTimeout)) => {
                "This takeover ended after a period of inactivity."
            }
            Self::Gone(TakeoverGone::Ended(MaxTtl)) => {
                "This takeover reached its maximum duration and ended."
            }
            Self::Gone(TakeoverGone::Ended(Done)) => {
                "This takeover link was already used and control was returned to the agent."
            }
            Self::Gone(TakeoverGone::ClaimedElsewhere) => {
                "This takeover link was already opened in another browser. Links are single-use."
            }
            Self::Gone(TakeoverGone::Ended(Superseded)) => {
                "A newer takeover link was issued for this session; this one is no longer valid."
            }
            Self::Gone(TakeoverGone::Ended(SessionClosed)) => {
                "The browser session behind this link was closed."
            }
            Self::Gone(TakeoverGone::Ended(SessionReaped)) => {
                "The browser session behind this link was closed automatically (idle or \
                 access expired)."
            }
            Self::Gone(TakeoverGone::NotClaimed) => {
                "Open the takeover page before connecting to it."
            }
        }
    }
}

/// Result of a successful `claim_page`.
#[derive(Debug)]
pub struct PageClaim {
    /// Set only on the first claim: the nonce for the `HttpOnly` claim cookie.
    pub new_nonce: Option<String>,
    pub handle: TakeoverHandle,
}

struct TakeoverEntry {
    token_hash: [u8; 32],
    session_id: String,
    launcher_session_id: String,
    created_at: Instant,
    /// When the page was first opened (Pending -> Claimed).
    claimed_at: Option<Instant>,
    last_activity: Instant,
    token_ttl: Duration,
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
    /// An unopened token lives for `token_ttl` from issue. Once claimed, the takeover
    /// lives until `idle_timeout` without human activity or `max_ttl` after the claim.
    fn expiry_reason(&self) -> Option<TakeoverEndReason> {
        match self.claimed_at {
            None if self.created_at.elapsed() >= self.token_ttl => {
                Some(TakeoverEndReason::TokenExpired)
            }
            None => None,
            Some(claimed_at) if claimed_at.elapsed() >= self.max_ttl => {
                Some(TakeoverEndReason::MaxTtl)
            }
            Some(_) if self.last_activity.elapsed() >= self.idle_timeout => {
                Some(TakeoverEndReason::IdleTimeout)
            }
            Some(_) => None,
        }
    }

    fn handle(&self) -> TakeoverHandle {
        TakeoverHandle {
            token_hash: self.token_hash,
            session_id: self.session_id.clone(),
            launcher_session_id: self.launcher_session_id.clone(),
        }
    }
}

fn is_token_shaped(raw_token: &str) -> bool {
    raw_token.len() == 64 && raw_token.bytes().all(|b| b.is_ascii_hexdigit())
}

struct Inner {
    /// Active takeover entries keyed by SHA-256 of the raw token.
    entries: HashMap<[u8; 32], TakeoverEntry>,
    /// Index from `browserd` session_id -> active token_hash.
    by_session: HashMap<String, [u8; 32]>,
    /// Recently closed/expired token hashes -> (close timestamp, reason) (returns `410 Gone`).
    tombstones: HashMap<[u8; 32], (Instant, TakeoverEndReason)>,
    tombstone_order: VecDeque<([u8; 32], Instant)>,
    /// Entries that expired inside a lookup path; their x11vnc still needs stopping.
    /// Drained by `reap_expired`.
    expired_unfinished: Vec<TakeoverHandle>,
}

impl Inner {
    fn record_tombstone(&mut self, token_hash: [u8; 32], reason: TakeoverEndReason) {
        let now = Instant::now();
        self.tombstones.insert(token_hash, (now, reason));
        self.tombstone_order.push_back((token_hash, now));
        while self.tombstone_order.len() > MAX_TOMBSTONES {
            if let Some((old_hash, old_ts)) = self.tombstone_order.pop_front() {
                if self.tombstones.get(&old_hash).map(|t| t.0) == Some(old_ts) {
                    self.tombstones.remove(&old_hash);
                }
            }
        }
    }

    fn prune_tombstones(&mut self) {
        while let Some((h, ts)) = self.tombstone_order.front().copied() {
            if ts.elapsed() >= TOMBSTONE_TTL {
                self.tombstone_order.pop_front();
                if self.tombstones.get(&h).map(|t| t.0) == Some(ts) {
                    self.tombstones.remove(&h);
                }
            } else {
                break;
            }
        }
    }

    /// Remove an entry, tombstone it with `reason`, and return its handle. Dropping the
    /// entry drops its WS cancel sender, which shuts down any live proxy task.
    fn remove_entry(
        &mut self,
        token_hash: &[u8; 32],
        reason: TakeoverEndReason,
    ) -> Option<TakeoverHandle> {
        let entry = self.entries.remove(token_hash)?;
        if self.by_session.get(&entry.session_id) == Some(token_hash) {
            self.by_session.remove(&entry.session_id);
        }
        self.record_tombstone(entry.token_hash, reason);
        Some(TakeoverHandle {
            token_hash: entry.token_hash,
            session_id: entry.session_id,
            launcher_session_id: entry.launcher_session_id,
        })
    }

    /// Remove an entry that expired while being looked up; queue it for cleanup.
    fn expire_entry(&mut self, token_hash: &[u8; 32], reason: TakeoverEndReason) {
        if let Some(h) = self.remove_entry(token_hash, reason) {
            self.expired_unfinished.push(h);
        }
    }

    fn lookup_hash(&self, raw_token: &str) -> Option<[u8; 32]> {
        if !is_token_shaped(raw_token) {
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

    fn tombstone_reason(&self, raw_token: &str) -> Option<TakeoverEndReason> {
        if !is_token_shaped(raw_token) {
            return None;
        }
        let presented = sha256_bytes(raw_token);
        let mut found = None;
        for (k, (_, reason)) in self.tombstones.iter() {
            if constant_time_eq(k, &presented) {
                found = Some(*reason);
            }
        }
        found
    }

    /// Resolve a raw token to a live (non-expired) entry hash, or explain why not.
    fn resolve(&mut self, raw_token: &str) -> std::result::Result<[u8; 32], TakeoverLookupError> {
        self.prune_tombstones();
        let Some(hash) = self.lookup_hash(raw_token) else {
            return Err(match self.tombstone_reason(raw_token) {
                Some(r) => TakeoverLookupError::Gone(TakeoverGone::Ended(r)),
                None => TakeoverLookupError::NotFound,
            });
        };
        if let Some(reason) = self.entries.get(&hash).and_then(|e| e.expiry_reason()) {
            self.expire_entry(&hash, reason);
            return Err(TakeoverLookupError::Gone(TakeoverGone::Ended(reason)));
        }
        Ok(hash)
    }
}

fn nonce_matches(claim_nonce: Option<&str>, expected_hash: &[u8; 32]) -> bool {
    claim_nonce
        .map(|n| constant_time_eq(&sha256_bytes(n), expected_hash))
        .unwrap_or(false)
}

const CLAIMED_ELSEWHERE: TakeoverLookupError =
    TakeoverLookupError::Gone(TakeoverGone::ClaimedElsewhere);

/// Manages single-use short-lived noVNC takeover tokens across sessions.
/// Never logs or persists raw token values.
pub struct TakeoverManager {
    inner: Mutex<Inner>,
    token_ttl: Duration,
    idle_timeout: Duration,
    max_ttl: Duration,
}

impl TakeoverManager {
    /// `token_ttl`: lifetime of an unopened link. `idle_timeout` / `max_ttl`: limits on a
    /// claimed takeover (inactivity, and hard cap counted from the claim).
    pub fn new(token_ttl: Duration, idle_timeout: Duration, max_ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                by_session: HashMap::new(),
                tombstones: HashMap::new(),
                tombstone_order: VecDeque::new(),
                expired_unfinished: Vec::new(),
            }),
            token_ttl,
            idle_timeout,
            max_ttl,
        }
    }

    pub fn token_ttl(&self) -> Duration {
        self.token_ttl
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn max_ttl(&self) -> Duration {
        self.max_ttl
    }

    /// Longest a single takeover can keep its session alive: unopened TTL + max claimed TTL.
    pub fn max_lifetime(&self) -> Duration {
        self.token_ttl + self.max_ttl
    }

    /// Issue a new single-use takeover token for `session_id`.
    /// Replaces any prior active token for the same session (tombstoned as `Superseded`).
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
            .and_then(|old_hash| inner.remove_entry(&old_hash, TakeoverEndReason::Superseded));

        inner.by_session.insert(session_id.clone(), token_hash);
        inner.entries.insert(
            token_hash,
            TakeoverEntry {
                token_hash,
                session_id: session_id.clone(),
                launcher_session_id: launcher_session_id.clone(),
                created_at: now,
                claimed_at: None,
                last_activity: now,
                token_ttl: self.token_ttl,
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
                token_ttl_secs: self.token_ttl.as_secs(),
                idle_timeout_secs: self.idle_timeout.as_secs(),
                max_ttl_secs: self.max_ttl.as_secs(),
            },
            replaced,
        )
    }

    /// Claim a `Pending` takeover page on first `GET /takeover/<token>/`, returning a new
    /// nonce (to set in an `HttpOnly; SameSite=Strict` cookie). This is the single-use
    /// redemption: it happens under the manager lock, so of N concurrent first visits exactly
    /// one wins and the rest get `ClaimedElsewhere`.
    ///
    /// If the takeover is already `Claimed`/`Connected` and the request presents the matching
    /// claim cookie, the page may be reloaded (`new_nonce: None`) — essential for iOS Safari,
    /// which reloads tabs when switching apps. Anything else is rejected with `410 Gone`.
    pub async fn claim_page(
        &self,
        raw_token: &str,
        claim_nonce: Option<&str>,
    ) -> std::result::Result<PageClaim, TakeoverLookupError> {
        let mut inner = self.inner.lock().await;
        let hash = inner.resolve(raw_token)?;
        let entry = inner.entries.get_mut(&hash).expect("resolved entry exists");
        let new_nonce = match entry.phase {
            TakeoverPhase::Pending => {
                let nonce = random_token_hex();
                let now = Instant::now();
                entry.claim_nonce_hash = Some(sha256_bytes(&nonce));
                entry.phase = TakeoverPhase::Claimed;
                entry.claimed_at = Some(now);
                entry.last_activity = now;
                Some(nonce)
            }
            TakeoverPhase::Claimed | TakeoverPhase::Connected => {
                let Some(expected_hash) = entry.claim_nonce_hash else {
                    return Err(CLAIMED_ELSEWHERE);
                };
                if !nonce_matches(claim_nonce, &expected_hash) {
                    return Err(CLAIMED_ELSEWHERE);
                }
                entry.last_activity = Instant::now();
                None
            }
        };
        Ok(PageClaim {
            new_nonce,
            handle: entry.handle(),
        })
    }

    /// Verify that `raw_token` is active and (once claimed) matches `claim_nonce`.
    /// Used for serving noVNC static assets under `/takeover/<token>/novnc/...`.
    pub async fn verify_asset_access(
        &self,
        raw_token: &str,
        claim_nonce: Option<&str>,
    ) -> std::result::Result<(), TakeoverLookupError> {
        let mut inner = self.inner.lock().await;
        let hash = inner.resolve(raw_token)?;
        let entry = inner.entries.get(&hash).expect("resolved entry exists");
        if let Some(expected_hash) = entry.claim_nonce_hash {
            if !nonce_matches(claim_nonce, &expected_hash) {
                return Err(CLAIMED_ELSEWHERE);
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
        let hash = inner.resolve(raw_token)?;
        let entry = inner.entries.get_mut(&hash).expect("resolved entry exists");
        if entry.phase == TakeoverPhase::Pending {
            return Err(TakeoverLookupError::Gone(TakeoverGone::NotClaimed));
        }
        let Some(expected_hash) = entry.claim_nonce_hash else {
            return Err(CLAIMED_ELSEWHERE);
        };
        if !nonce_matches(claim_nonce, &expected_hash) {
            return Err(CLAIMED_ELSEWHERE);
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
            handle: entry.handle(),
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

    /// True if `token_hash` still names a live entry (used to detect races with close/done).
    pub async fn is_live_hash(&self, token_hash: &[u8; 32]) -> bool {
        let inner = self.inner.lock().await;
        inner
            .entries
            .get(token_hash)
            .map(|e| e.expiry_reason().is_none())
            .unwrap_or(false)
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
        let hash = inner.resolve(raw_token)?;
        if !is_admin {
            if let Some(expected_hash) = inner.entries.get(&hash).and_then(|e| e.claim_nonce_hash) {
                if !nonce_matches(claim_nonce, &expected_hash) {
                    return Err(CLAIMED_ELSEWHERE);
                }
            }
        }
        inner
            .remove_entry(&hash, TakeoverEndReason::Done)
            .ok_or(TakeoverLookupError::NotFound)
    }

    /// Cancel any active takeover for `session_id` (e.g. on session close/reap).
    pub async fn cancel_for_session(
        &self,
        session_id: &str,
        reason: TakeoverEndReason,
    ) -> Option<TakeoverHandle> {
        let mut inner = self.inner.lock().await;
        let hash = inner.by_session.remove(session_id)?;
        inner.remove_entry(&hash, reason)
    }

    /// Return true if a non-expired human takeover is currently active for `session_id`.
    pub async fn is_active(&self, session_id: &str) -> bool {
        let mut inner = self.inner.lock().await;
        let Some(&hash) = inner.by_session.get(session_id) else {
            return false;
        };
        if let Some(entry) = inner.entries.get(&hash) {
            if let Some(reason) = entry.expiry_reason() {
                inner.expire_entry(&hash, reason);
                return false;
            }
            return true;
        }
        inner.by_session.remove(session_id);
        false
    }

    /// `(session_id, launcher_session_id)` of every non-expired takeover (pending or claimed).
    /// The session reaper exempts these sessions; bounded by each entry's own expiry.
    pub async fn live_takeovers(&self) -> Vec<(String, String)> {
        let inner = self.inner.lock().await;
        inner
            .entries
            .values()
            .filter(|e| e.expiry_reason().is_none())
            .map(|e| (e.session_id.clone(), e.launcher_session_id.clone()))
            .collect()
    }

    /// Fail agent CDP actions with `409 Conflict` (`TAKEOVER_ACTIVE`) while a human
    /// takeover is active on `session_id`. Expired entries are removed here and cleaned
    /// up by the next `reap_expired`.
    pub async fn ensure_not_active(&self, session_id: &str) -> Result<()> {
        if self.is_active(session_id).await {
            return Err(BrowserError::Conflict(
                "TAKEOVER_ACTIVE: human takeover is currently active on this session; \
                 wait until the human finishes and clicks Done"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Reap all takeovers that have exceeded their TTLs, plus any that expired during a
    /// lookup since the last call. The caller must stop x11vnc for each returned handle.
    pub async fn reap_expired(&self) -> Vec<TakeoverHandle> {
        let mut inner = self.inner.lock().await;
        inner.prune_tombstones();
        let expired: Vec<([u8; 32], TakeoverEndReason)> = inner
            .entries
            .iter()
            .filter_map(|(h, e)| e.expiry_reason().map(|r| (*h, r)))
            .collect();
        let mut out = std::mem::take(&mut inner.expired_unfinished);
        out.extend(
            expired
                .into_iter()
                .filter_map(|(h, r)| inner.remove_entry(&h, r)),
        );
        out
    }
}

/// Case-insensitive user-agent substrings of link-preview / unfurl bots and crawlers.
const PREVIEW_BOT_UA_MARKERS: &[&str] = &[
    "slackbot",
    "slack-imgproxy",
    "twitterbot",
    "facebookexternalhit",
    "facebot",
    "telegrambot",
    "whatsapp",
    "discordbot",
    "linkpreview",
    "googlebot",
    "google-inspectiontool",
    "adsbot-google",
    "bingbot",
    "bingpreview",
    "linkedinbot",
    "skypeuripreview",
    "microsoftpreview",
    "applebot",
    "redditbot",
    "pinterestbot",
    "embedly",
    "iframely",
    "vkshare",
    "yandexbot",
    "duckduckbot",
    "baiduspider",
    "crawler",
    "spider",
];

/// True if this request must NOT redeem a takeover token: `HEAD` requests, browser
/// prefetch/prerender, and known link-preview bots.
///
/// This only ever causes the server to *skip* redemption and return a static page with no
/// secrets, so a spoofed user-agent cannot gain anything — it can only fail to claim.
pub fn is_link_preview_request(method: &Method, headers: &HeaderMap) -> bool {
    if method == Method::HEAD {
        return true;
    }
    let header_has = |name: &str, needle: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_ascii_lowercase().contains(needle))
            .unwrap_or(false)
    };
    // Chromium speculative prefetch/prerender and Safari link previews.
    if header_has("sec-purpose", "prefetch")
        || header_has("purpose", "prefetch")
        || header_has("x-purpose", "preview")
        || header_has("x-moz", "prefetch")
    {
        return true;
    }
    let Some(ua) = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
    else {
        return false;
    };
    PREVIEW_BOT_UA_MARKERS.iter().any(|m| ua.contains(m))
}

/// Minimal page served to link-preview bots / `HEAD`. Contains no token, session or
/// status information, so it is safe to be cached and shown in a chat unfurl.
pub fn takeover_preview_html() -> &'static str {
    r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="robots" content="noindex, nofollow" />
<meta name="referrer" content="no-referrer" />
<meta property="og:title" content="browserd — human takeover link" />
<meta property="og:description" content="One-time link. Open it in your browser to take control." />
<title>browserd — human takeover link</title>
</head>
<body>
<p>This is a one-time browserd takeover link. Open it in your browser to take control.</p>
</body>
</html>
"##
}

/// Page shown when a takeover link no longer works, stating why. All text is static.
pub fn takeover_ended_html(err: &TakeoverLookupError) -> String {
    let title = match err.category() {
        "not_found" => "Takeover link not found",
        "expired" => "Takeover link expired",
        "already_used" => "Takeover link already used",
        "superseded" => "Takeover link replaced",
        "session_closed" => "Browser session closed",
        _ => "Takeover link unavailable",
    };
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" />
<meta name="referrer" content="no-referrer" />
<title>browserd — {title}</title>
<style>
  body {{ margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         background: #0d1117; color: #e6edf3; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
  main {{ max-width: 32rem; padding: 24px; text-align: center; }}
  .hint {{ color: #8b949e; font-size: 0.9rem; }}
</style>
</head>
<body>
<main data-reason="{reason}" data-category="{category}">
<h1>{title}</h1>
<p>{message}</p>
<p class="hint">Ask the agent for a new takeover link if you still need to take control.</p>
</main>
</body>
</html>
"##,
        reason = err.reason(),
        category = err.category(),
        message = err.message(),
    )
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
        let mgr = TakeoverManager::new(
            Duration::from_secs(900),
            Duration::from_secs(300),
            Duration::from_secs(900),
        );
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
        let nonce = mgr
            .claim_page(&issued.token, None)
            .await
            .unwrap()
            .new_nonce
            .unwrap();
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
            .new_nonce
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
            .new_nonce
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

    fn gone(r: TakeoverEndReason) -> TakeoverLookupError {
        TakeoverLookupError::Gone(TakeoverGone::Ended(r))
    }

    #[tokio::test]
    async fn unopened_token_uses_token_ttl_not_idle_timeout() {
        // Idle timeout (40ms) is much shorter than the unopened-token TTL (300ms): a pending
        // link must survive past the idle timeout (the 5-minute bug from infra's report).
        let mgr = TakeoverManager::new(
            Duration::from_millis(300),
            Duration::from_millis(40),
            Duration::from_secs(60),
        );
        let (issued, _) = mgr.issue("sess".into(), "launch".into()).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(mgr.reap_expired().await.is_empty());
        assert!(mgr.is_active("sess").await);
        assert_eq!(mgr.live_takeovers().await.len(), 1);

        tokio::time::sleep(Duration::from_millis(260)).await;
        assert!(mgr.live_takeovers().await.is_empty());
        let reaped = mgr.reap_expired().await;
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].session_id, "sess");
        assert!(mgr.ensure_not_active("sess").await.is_ok());
        let err = mgr.claim_page(&issued.token, None).await.unwrap_err();
        assert_eq!(err, gone(TakeoverEndReason::TokenExpired));
        assert_eq!(err.category(), "expired");
        assert_eq!(err.reason(), "token_ttl");
    }

    #[tokio::test]
    async fn expired_during_lookup_is_still_handed_to_reaper() {
        let mgr = TakeoverManager::new(
            Duration::from_millis(30),
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let (issued, _) = mgr.issue("sess".into(), "launch".into()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The page visit notices the expiry first...
        assert_eq!(
            mgr.claim_page(&issued.token, None).await.unwrap_err(),
            gone(TakeoverEndReason::TokenExpired)
        );
        // ...and the reaper still gets the handle so it can stop x11vnc.
        let reaped = mgr.reap_expired().await;
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].launcher_session_id, "launch");
    }

    #[tokio::test]
    async fn claimed_takeover_idle_timeout_and_max_ttl() {
        let mgr = TakeoverManager::new(
            Duration::from_secs(60),
            Duration::from_millis(40),
            Duration::from_secs(60),
        );
        let (issued, _) = mgr.issue("s1".into(), "l1".into()).await;
        mgr.claim_page(&issued.token, None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(mgr.reap_expired().await.len(), 1);
        let err = mgr.claim_page(&issued.token, None).await.unwrap_err();
        assert_eq!(err, gone(TakeoverEndReason::IdleTimeout));
        assert_eq!(err.category(), "expired");

        // Max TTL counts from the claim, not from issue.
        let mgr = TakeoverManager::new(
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_millis(60),
        );
        let (issued, _) = mgr.issue("s2".into(), "l2".into()).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let nonce = mgr
            .claim_page(&issued.token, None)
            .await
            .unwrap()
            .new_nonce
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let err = mgr
            .claim_page(&issued.token, Some(&nonce))
            .await
            .unwrap_err();
        assert_eq!(err, gone(TakeoverEndReason::MaxTtl));
        assert_eq!(err.reason(), "max_ttl");
    }

    #[tokio::test]
    async fn each_end_reason_is_reported() {
        let mgr = TakeoverManager::new(
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let not_found = mgr.claim_page(&"b".repeat(64), None).await.unwrap_err();
        assert_eq!(not_found, TakeoverLookupError::NotFound);
        assert_eq!(not_found.category(), "not_found");
        assert!(matches!(
            mgr.claim_page("not-a-token", None).await,
            Err(TakeoverLookupError::NotFound)
        ));

        // Done -> already used.
        let (t, _) = mgr.issue("s-done".into(), "l".into()).await;
        let nonce = mgr
            .claim_page(&t.token, None)
            .await
            .unwrap()
            .new_nonce
            .unwrap();
        mgr.finish_by_token(&t.token, Some(&nonce), false)
            .await
            .unwrap();
        let err = mgr.claim_page(&t.token, Some(&nonce)).await.unwrap_err();
        assert_eq!(err, gone(TakeoverEndReason::Done));
        assert_eq!(err.category(), "already_used");

        // Claimed by another browser -> already used.
        let (t, _) = mgr.issue("s-claimed".into(), "l".into()).await;
        mgr.claim_page(&t.token, None).await.unwrap();
        let err = mgr.claim_page(&t.token, None).await.unwrap_err();
        assert_eq!(err, CLAIMED_ELSEWHERE);
        assert_eq!(err.category(), "already_used");

        // Re-issue for the same session -> superseded.
        let (old, _) = mgr.issue("s-re".into(), "l".into()).await;
        let (_new, replaced) = mgr.issue("s-re".into(), "l".into()).await;
        assert!(replaced.is_some());
        let err = mgr.claim_page(&old.token, None).await.unwrap_err();
        assert_eq!(err, gone(TakeoverEndReason::Superseded));
        assert_eq!(err.category(), "superseded");

        // Session closed / reaped while the link is still pending -> session closed.
        for (sid, reason, code) in [
            (
                "s-closed",
                TakeoverEndReason::SessionClosed,
                "session_closed",
            ),
            (
                "s-reaped",
                TakeoverEndReason::SessionReaped,
                "session_reaped",
            ),
        ] {
            let (t, _) = mgr.issue(sid.into(), "l".into()).await;
            assert!(mgr.cancel_for_session(sid, reason).await.is_some());
            let err = mgr.claim_page(&t.token, None).await.unwrap_err();
            assert_eq!(err, gone(reason));
            assert_eq!(err.category(), "session_closed");
            assert_eq!(err.reason(), code);
            assert!(!mgr.is_active(sid).await);
        }
    }

    #[tokio::test]
    async fn session_close_cancels_live_websocket() {
        let mgr = TakeoverManager::new(
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let (t, _) = mgr.issue("s".into(), "l".into()).await;
        let nonce = mgr
            .claim_page(&t.token, None)
            .await
            .unwrap()
            .new_nonce
            .unwrap();
        let lease = mgr.claim_ws(&t.token, Some(&nonce)).await.unwrap();
        mgr.cancel_for_session("s", TakeoverEndReason::SessionClosed)
            .await
            .unwrap();
        // Sender dropped with the entry -> proxy task's cancel future resolves.
        assert!(lease.cancel_rx.await.is_err());
        assert!(!mgr.is_live_hash(&lease.handle.token_hash).await);
    }

    #[tokio::test]
    async fn concurrent_redemption_has_exactly_one_winner() {
        let mgr = std::sync::Arc::new(TakeoverManager::new(
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
        ));
        let (t, _) = mgr.issue("s".into(), "l".into()).await;
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let mgr = std::sync::Arc::clone(&mgr);
            let token = t.token.clone();
            tasks.push(tokio::spawn(
                async move { mgr.claim_page(&token, None).await },
            ));
        }
        let mut winners = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(c) => {
                    assert!(c.new_nonce.is_some());
                    winners += 1;
                }
                Err(e) => assert_eq!(e, CLAIMED_ELSEWHERE),
            }
        }
        assert_eq!(winners, 1);
    }

    fn headers_with_ua(ua: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, ua.parse().unwrap());
        h
    }

    #[test]
    fn detects_head_and_link_preview_bots() {
        let bots = [
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            "Slack-ImgProxy (+https://api.slack.com/robots)",
            "Twitterbot/1.0",
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0",
            "TelegramBot (like TwitterBot)",
            "WhatsApp/2.23.20.0 A",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            "LinkPreview/1.0",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "LinkedInBot/1.0 (compatible; Mozilla/5.0)",
        ];
        for ua in bots {
            assert!(
                is_link_preview_request(&Method::GET, &headers_with_ua(ua)),
                "not detected as preview bot: {ua}"
            );
        }
        let browsers = [
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
        ];
        for ua in browsers {
            assert!(!is_link_preview_request(&Method::GET, &headers_with_ua(ua)));
            // HEAD never redeems, whatever the UA.
            assert!(is_link_preview_request(&Method::HEAD, &headers_with_ua(ua)));
        }
        assert!(!is_link_preview_request(&Method::GET, &HeaderMap::new()));
        let mut prefetch = headers_with_ua(browsers[1]);
        prefetch.insert("sec-purpose", "prefetch;prerender".parse().unwrap());
        assert!(is_link_preview_request(&Method::GET, &prefetch));
    }

    #[test]
    fn preview_and_ended_pages_contain_no_secrets() {
        let preview = takeover_preview_html();
        assert!(!preview.contains("/takeover/"));
        assert!(!preview.contains("rfb.js"));
        let page = takeover_ended_html(&gone(TakeoverEndReason::TokenExpired));
        assert!(page.contains("Takeover link expired"));
        assert!(page.contains("data-reason=\"token_ttl\""));
        let page = takeover_ended_html(&gone(TakeoverEndReason::SessionReaped));
        assert!(page.contains("Browser session closed"));
    }

    #[test]
    fn extracts_claim_cookie() {
        let hdr = format!("foo=bar; {TAKEOVER_CLAIM_COOKIE}=abc123; baz=qux");
        assert_eq!(extract_claim_cookie(Some(&hdr)).as_deref(), Some("abc123"));
        assert_eq!(extract_claim_cookie(Some("foo=bar")), None);
        assert_eq!(extract_claim_cookie(None), None);
    }
}
