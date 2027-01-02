pub const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>browserd — Zero-Leak Secret & Session Console</title>
<style>
  :root {
    --bg: #0d1117;
    --panel: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --ok: #3fb950;
    --warn: #d29922;
    --danger: #f85149;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .wrap { max-width: 860px; margin: 28px auto; padding: 0 16px; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 20px;
  }
  h1 { font-size: 1.25rem; margin: 0; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 0.78rem; border: 1px solid var(--border); background: #21262d;
  }
  .badge.ok { border-color: var(--ok); color: var(--ok); }
  .badge.warn { border-color: var(--warn); color: var(--warn); }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 8px; padding: 16px; margin-bottom: 18px;
  }
  .card h2 { font-size: 1rem; margin: 0 0 12px 0; color: var(--accent); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
  label { display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 4px; }
  input, select, textarea {
    width: 100%; padding: 8px 10px; border-radius: 6px;
    border: 1px solid var(--border); background: var(--bg); color: var(--text);
    font-family: inherit; font-size: 0.9rem;
  }
  .row { display: flex; gap: 10px; align-items: flex-end; flex-wrap: wrap; }
  .row > * { flex: 1; min-width: 160px; }
  button {
    padding: 8px 14px; border-radius: 6px; border: 1px solid var(--border);
    background: #238636; color: #fff; font-weight: 600; cursor: pointer;
    font-family: inherit; font-size: 0.88rem;
  }
  button.secondary { background: #21262d; color: var(--text); }
  button.danger { background: #da3633; border-color: #f85149; padding: 4px 10px; font-size: 0.8rem; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
  th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .msg { padding: 8px 12px; border-radius: 6px; margin-bottom: 12px; font-size: 0.86rem; display: none; }
  .msg.ok { display: block; background: rgba(63,185,80,0.15); border: 1px solid var(--ok); color: var(--ok); }
  .msg.err { display: block; background: rgba(248,81,73,0.15); border: 1px solid var(--danger); color: var(--danger); }
  .stat { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; }
  .stat .k { font-size: 0.75rem; color: var(--muted); }
  .stat .v { font-size: 1.05rem; font-weight: 600; margin-top: 2px; }
  .check-row { display: flex; align-items: center; gap: 8px; margin-top: 8px; font-size: 0.85rem; }
  .check-row input { width: auto; }
  .hidden { display: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>browserd</h1>
      <div style="font-size:0.8rem;color:var(--muted)">Zero-Leak Origin-Bound Secret &amp; TOTP Console</div>
    </div>
    <div id="healthBadge" class="badge">checking...</div>
  </header>

  <div id="flash" class="msg"></div>

  <section class="card" id="authCard">
    <h2>Admin Unlock</h2>
    <p style="margin:0 0 10px 0;font-size:0.84rem;color:var(--muted)">
      Enter your <span class="mono">BROWSERD_ADMIN_TOKEN</span>. Stored in <span class="mono">sessionStorage</span> only (never in URLs).
    </p>
    <div class="row">
      <div>
        <label for="tokenInput">Admin Bearer Token</label>
        <input id="tokenInput" type="password" placeholder="Paste bearer token..." autocomplete="off" />
      </div>
      <div style="flex:0 0 auto">
        <button id="unlockBtn" type="button">Unlock</button>
        <button id="lockBtn" type="button" class="secondary hidden">Lock</button>
      </div>
    </div>
  </section>

  <section class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
      <h2 style="margin:0">Daemon &amp; Engine Status</h2>
      <button id="refreshBtn" type="button" class="secondary">Refresh</button>
    </div>
    <div class="grid">
      <div class="stat"><div class="k">Version</div><div class="v mono" id="stVersion">—</div></div>
      <div class="stat"><div class="k">Active Sessions</div><div class="v mono" id="stSessions">—</div></div>
      <div class="stat"><div class="k">Tier-0 (HTTP/DOM)</div><div class="v mono" style="color:var(--ok)">ready</div></div>
      <div class="stat"><div class="k">Tier-1 (Lightpanda)</div><div class="v mono" id="stLightpanda">—</div></div>
    </div>
  </section>

  <section class="card" id="takeover">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
      <h2 style="margin:0">Human Takeover (noVNC)</h2>
    </div>
    <p style="margin:0 0 10px 0;font-size:0.84rem;color:var(--muted)">
      Launch a short-lived, single-use interactive viewer for an active Chromium session (e.g. to solve a CAPTCHA or 2FA prompt). Agent actions pause until you tap <strong>Done — Resume Agent</strong>.
    </p>
    <div class="row">
      <div>
        <label for="tkSessionId">Chromium Session ID</label>
        <input id="tkSessionId" class="mono" placeholder="Paste session_id…" autocomplete="off" />
      </div>
      <div style="flex:0 0 auto">
        <button id="tkStartBtn" type="button">Start Takeover</button>
      </div>
    </div>
    <div id="tkResult" style="margin-top:10px;font-size:0.86rem"></div>
  </section>

  <section class="card" id="handoff">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
      <h2 style="margin:0">Cookie Handoff (Human Verification)</h2>
      <span class="badge" id="handoffCount">0 pending</span>
    </div>
    <p style="margin:0 0 12px 0;font-size:0.84rem;color:var(--muted)">
      When an agent hits a CAPTCHA or Cloudflare Turnstile, open the site in your own browser, complete verification, and send your cookies via the 1-click Chrome extension or paste them below (<span class="mono">Cookie:</span> header, Cookie-Editor JSON, or <span class="mono">cookies.txt</span>).
    </p>
    <div style="border:1px solid var(--border);background:var(--bg);border-radius:6px;padding:12px;margin-bottom:14px">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px">
        <div style="font-weight:600;font-size:0.88rem;color:var(--accent)">1-Click Chrome Extension (Unpacked MV3)</div>
        <a href="/ui/browserd-extension.zip" download="browserd-extension.zip" style="display:inline-block;padding:6px 12px;border-radius:6px;background:#238636;color:#fff;text-decoration:none;font-weight:600;font-size:0.82rem;border:1px solid var(--border)">Download 1-Click Chrome Extension (.zip)</a>
      </div>
      <ol style="margin:0;padding-left:18px;font-size:0.8rem;color:var(--muted);line-height:1.55">
        <li>Download and unzip <span class="mono">browserd-extension.zip</span>.</li>
        <li>Open <span class="mono">chrome://extensions</span>, enable <strong>Developer mode</strong>, click <strong>Load unpacked</strong>, and select the <span class="mono">browserd-extension</span> folder.</li>
        <li>Open the extension's <strong>Options</strong> once to save your <span class="mono">browserd</span> URL &amp; admin token, then click the toolbar icon on any logged-in tab to send cookies in 1 click.</li>
      </ol>
    </div>
    <div id="handoffsList" style="margin-bottom:14px"></div>
    <form id="cookieForm">
      <input id="ckHandoffId" type="hidden" />
      <div class="row" style="margin-bottom:10px">
        <div>
          <label for="ckOrigin">Target Origin</label>
          <input id="ckOrigin" required placeholder="https://example.com" />
        </div>
        <div>
          <label for="ckProfile">Profile (optional, persisted encrypted)</label>
          <input id="ckProfile" placeholder="e.g. default" />
        </div>
        <div>
          <label for="ckSession">Live Session ID (optional)</label>
          <input id="ckSession" placeholder="auto-filled from handoff" />
        </div>
      </div>
      <div style="margin-bottom:10px">
        <label for="ckUserAgent">Browser User-Agent (auto-filled from your browser — crucial for <span class="mono">cf_clearance</span>)</label>
        <input id="ckUserAgent" placeholder="Mozilla/5.0 ..." />
      </div>
      <div style="margin-bottom:10px">
        <label for="ckCookies">Cookies (<span class="mono">Cookie:</span> header, JSON array, or Netscape <span class="mono">cookies.txt</span>)</label>
        <textarea id="ckCookies" rows="3" required placeholder="cf_clearance=...; session=...   OR   [{&quot;name&quot;:&quot;...&quot;,&quot;value&quot;:&quot;...&quot;}]"></textarea>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="secondary" id="ckClearBtn">Clear</button>
        <button type="submit">Import Cookies</button>
      </div>
    </form>
  </section>

  <section class="card">
    <h2>Add Origin-Bound Secret or TOTP</h2>
    <form id="addForm">
      <div class="row" style="margin-bottom:10px">
        <div>
          <label for="handle">Handle</label>
          <input id="handle" required placeholder="e.g. github_pass or github_2fa" />
        </div>
        <div>
          <label for="kind">Kind</label>
          <select id="kind">
            <option value="password">Password</option>
            <option value="totp">TOTP (otpauth:// or Base32)</option>
          </select>
        </div>
        <div>
          <label for="ttl">TTL</label>
          <select id="ttl">
            <option value="900">15m</option>
            <option value="3600" selected>1h</option>
            <option value="86400">24h</option>
            <option value="">never</option>
          </select>
        </div>
      </div>
      <div style="margin-bottom:10px">
        <label for="pasteUrl">Quick Paste Page URL (auto-fills Origin &amp; Handle)</label>
        <input id="pasteUrl" type="url" placeholder="Paste any URL e.g. https://github.com/login" autocomplete="off" />
      </div>
      <div style="margin-bottom:10px">
        <label for="value">Secret Value (Password, Base32 TOTP seed, or full <span class="mono">otpauth://</span> URI)</label>
        <input id="value" type="password" required autocomplete="current-password" placeholder="Tap AutoFill or paste secret (never shown again)" />
      </div>
      <div style="margin-bottom:10px">
        <label for="origins">Allowed Origins (comma or newline separated, exact <span class="mono">scheme://host[:port]</span>)</label>
        <input id="origins" required placeholder="https://github.com" />
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
        <label class="check-row"><input id="ephemeral" type="checkbox" /> Ephemeral (RAM only, not persisted to encrypted vault)</label>
        <button type="submit">Store Secret</button>
      </div>
    </form>
  </section>

  <section class="card">
    <h2>Active Secrets (Metadata Only — Values Never Exposed)</h2>
    <table>
      <thead>
        <tr>
          <th>Handle</th>
          <th>Kind</th>
          <th>Allowed Origins</th>
          <th>Expires</th>
          <th>Storage</th>
          <th></th>
        </tr>
      </thead>
      <tbody id="secretsBody">
        <tr><td colspan="6" style="color:var(--muted)">Loading...</td></tr>
      </tbody>
    </table>
  </section>

  <section class="card" id="passkeys">
    <h2>Passkeys (WebAuthn / CTAP2 — Encrypted Vault, Metadata Only)</h2>
    <p style="margin:0 0 12px 0;font-size:0.84rem;color:var(--muted)">
      Passkeys registered during Chromium human takeover are automatically persisted encrypted in <span class="mono">secrets.vault.json</span> and injected strictly when both <span class="mono">profile</span> and <span class="mono">rp_id</span> match the session. Unscoped passkeys (no profile) and ephemeral sessions are never injected. Private keys are never returned or displayed.
    </p>
    <table style="margin-bottom:14px">
      <thead>
        <tr>
          <th>RP ID</th>
          <th>User / Label</th>
          <th>Sign Count</th>
          <th>Last Used</th>
          <th>Profile</th>
          <th></th>
        </tr>
      </thead>
      <tbody id="passkeysBody">
        <tr><td colspan="6" style="color:var(--muted)">Unlock to view passkeys.</td></tr>
      </tbody>
    </table>
    <form id="passkeyForm">
      <div class="row" style="margin-bottom:10px">
        <div>
          <label for="pkRpId">RP ID (domain)</label>
          <input id="pkRpId" required placeholder="github.com" />
        </div>
        <div>
          <label for="pkUserName">User Name (optional)</label>
          <input id="pkUserName" placeholder="alice" />
        </div>
        <div>
          <label for="pkLabel">Label (optional)</label>
          <input id="pkLabel" placeholder="Alice GitHub" />
        </div>
      </div>
      <div class="row" style="margin-bottom:10px">
        <div>
          <label for="pkProfile">Profile (required for injection)</label>
          <input id="pkProfile" class="mono" placeholder="default" />
        </div>
        <div>
          <label for="pkSignCount">Initial Sign Count</label>
          <input id="pkSignCount" type="number" min="0" value="0" />
        </div>
      </div>
      <div class="row" style="margin-bottom:10px">
        <div>
          <label for="pkCredId">Credential ID (base64 / base64url)</label>
          <input id="pkCredId" class="mono" required autocomplete="off" placeholder="base64url credential id" />
        </div>
        <div>
          <label for="pkUserHandle">User Handle (optional base64 / base64url)</label>
          <input id="pkUserHandle" class="mono" autocomplete="off" placeholder="optional" />
        </div>
      </div>
      <div style="margin-bottom:10px">
        <label for="pkPrivKey">PKCS#8 Private Key (base64 DER — zeroized, never shown again)</label>
        <input id="pkPrivKey" type="password" class="mono" required autocomplete="off" placeholder="MIGHAgEAMBMGByqGSM49..." />
      </div>
      <div style="display:flex;justify-content:flex-end">
        <button type="submit">Import Passkey</button>
      </div>
    </form>
  </section>
</div>

<script>
const TOKEN_KEY = "browserd_admin_token";
const $ = (id) => document.getElementById(id);

function getToken() { return sessionStorage.getItem(TOKEN_KEY) || ""; }

function flash(msg, isErr) {
  const el = $("flash");
  el.textContent = msg;
  el.className = "msg " + (isErr ? "err" : "ok");
  setTimeout(() => { el.className = "msg"; }, 5000);
}

function syncAuthUi() {
  const has = !!getToken();
  $("tokenInput").value = has ? "••••••••••••••••" : "";
  $("tokenInput").disabled = has;
  $("unlockBtn").classList.toggle("hidden", has);
  $("lockBtn").classList.toggle("hidden", !has);
}

$("unlockBtn").addEventListener("click", async () => {
  const tok = $("tokenInput").value.trim();
  if (!tok) { flash("Enter an admin bearer token first.", true); return; }
  const resp = await fetch("/admin/status", { headers: { Authorization: "Bearer " + tok } });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    flash("Authentication failed: " + (err.error || resp.status), true);
    return;
  }
  sessionStorage.setItem(TOKEN_KEY, tok);
  syncAuthUi();
  flash("Admin console unlocked.", false);
  refreshAll();
});

$("lockBtn").addEventListener("click", () => {
  sessionStorage.removeItem(TOKEN_KEY);
  syncAuthUi();
  flash("Admin token cleared from sessionStorage.", false);
});

async function refreshAll() {
  try {
    const h = await fetch("/health").then(r => r.json());
    $("healthBadge").textContent = "online • v" + (h.version || "?");
    $("healthBadge").className = "badge ok";
    $("stVersion").textContent = h.version || "—";
    $("stSessions").textContent = String(h.sessions ?? "—");
    const lp = h.lightpanda || {};
    $("stLightpanda").textContent = lp.mode === "remote"
      ? ("remote (" + (lp.active_sessions || 0) + " active)")
      : (lp.running ? ("active (" + (lp.active_sessions || 0) + " sessions)") : "idle (0 MB)");
  } catch (e) {
    $("healthBadge").textContent = "offline";
    $("healthBadge").className = "badge warn";
  }

  try {
    const data = await fetch("/secrets", { headers: { Authorization: "Bearer " + getToken() } }).then(r => r.json());
    const list = data.secrets || [];
    const tbody = $("secretsBody");
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted)">No active secrets stored.</td></tr>';
      return;
    }
    tbody.innerHTML = "";
    for (const s of list) {
      const tr = document.createElement("tr");
      const exp = s.expires_at ? new Date(s.expires_at).toLocaleString() : "never";
      tr.innerHTML = `
        <td class="mono"></td>
        <td><span class="badge"></span></td>
        <td class="mono"></td>
        <td></td>
        <td></td>
        <td><button type="button" class="danger">Revoke</button></td>
      `;
      tr.children[0].textContent = s.handle;
      tr.children[1].firstChild.textContent = s.kind;
      tr.children[2].textContent = (s.allowed_origins || []).join(", ");
      tr.children[3].textContent = exp;
      tr.children[4].textContent = s.ephemeral ? "RAM" : "Vault";
      tr.children[5].firstChild.addEventListener("click", () => deleteSecret(s.handle));
      tbody.appendChild(tr);
    }
  } catch (e) {
    flash("Failed to load secrets list.", true);
  }
  await refreshPasskeys();
  await refreshHandoffs();
}

async function refreshPasskeys() {
  const tbody = $("passkeysBody");
  const tok = getToken();
  if (!tok) {
    tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted)">Unlock to view passkeys.</td></tr>';
    return;
  }
  try {
    const resp = await fetch("/admin/passkeys", { headers: { Authorization: "Bearer " + tok } });
    if (!resp.ok) return;
    const data = await resp.json();
    const list = data.passkeys || [];
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted)">No passkeys stored.</td></tr>';
      return;
    }
    tbody.innerHTML = "";
    for (const p of list) {
      const tr = document.createElement("tr");
      const lastUsed = p.last_used_at ? new Date(p.last_used_at).toLocaleString() : "never";
      const display = [p.user_name, p.label].filter(Boolean).join(" • ") || "—";
      tr.innerHTML = `
        <td class="mono"></td>
        <td></td>
        <td class="mono"></td>
        <td></td>
        <td></td>
        <td><button type="button" class="danger">Delete</button></td>
      `;
      tr.children[0].textContent = p.rp_id;
      tr.children[1].textContent = display;
      tr.children[2].textContent = String(p.sign_count ?? 0);
      tr.children[3].textContent = lastUsed;
      const profCell = tr.children[4];
      const profWrap = document.createElement("div");
      profWrap.style.cssText = "display:flex;gap:6px;align-items:center";
      const profInput = document.createElement("input");
      profInput.className = "mono";
      profInput.style.cssText = "min-width:120px;padding:4px 6px;font-size:0.8rem";
      profInput.placeholder = "(unscoped)";
      profInput.value = p.profile || "";
      const saveBtn = document.createElement("button");
      saveBtn.type = "button";
      saveBtn.textContent = "Save";
      saveBtn.style.cssText = "padding:4px 8px;font-size:0.78rem";
      saveBtn.addEventListener("click", () => updatePasskeyProfile(p.id, profInput.value.trim() || null));
      profWrap.appendChild(profInput);
      profWrap.appendChild(saveBtn);
      profCell.appendChild(profWrap);
      if (!p.profile) {
        const warn = document.createElement("div");
        warn.style.cssText = "font-size:0.72rem;color:var(--warn);margin-top:2px";
        warn.textContent = "unscoped — never injected";
        profCell.appendChild(warn);
      }
      tr.children[5].firstChild.addEventListener("click", () => deletePasskey(p.id, p.rp_id));
      tbody.appendChild(tr);
    }
  } catch (_) {}
}

async function updatePasskeyProfile(id, profile) {
  const tok = getToken();
  if (!tok) { flash("Unlock with admin token first.", true); return; }
  const resp = await fetch("/admin/passkeys/" + encodeURIComponent(id), {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + tok },
    body: JSON.stringify({ profile })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { flash(data.error || "Update passkey profile failed", true); return; }
  flash("Updated passkey profile to '" + (data.passkey?.profile || "(unscoped)") + "'.", false);
  refreshPasskeys();
}

async function deletePasskey(id, rpId) {
  const tok = getToken();
  if (!tok) { flash("Unlock with admin token first.", true); return; }
  const resp = await fetch("/admin/passkeys/" + encodeURIComponent(id), {
    method: "DELETE",
    headers: { Authorization: "Bearer " + tok }
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { flash(data.error || "Delete passkey failed", true); return; }
  flash("Deleted passkey for '" + rpId + "'.", false);
  refreshPasskeys();
}

$("passkeyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const tok = getToken();
  if (!tok) { flash("Unlock with admin token first.", true); return; }
  const payload = {
    action: "put",
    rp_id: $("pkRpId").value.trim(),
    credential_id: $("pkCredId").value.trim(),
    private_key_pkcs8: $("pkPrivKey").value.trim(),
    user_handle: $("pkUserHandle").value.trim() || null,
    user_name: $("pkUserName").value.trim() || null,
    label: $("pkLabel").value.trim() || null,
    profile: $("pkProfile").value.trim() || null,
    sign_count: parseInt($("pkSignCount").value || "0", 10) || 0,
  };
  const resp = await fetch("/admin/passkeys", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + tok },
    body: JSON.stringify(payload)
  });
  const data = await resp.json().catch(() => ({}));
  $("pkPrivKey").value = "";
  if (!resp.ok) { flash(data.error || "Failed to import passkey", true); return; }
  $("pkCredId").value = "";
  $("pkUserHandle").value = "";
  flash("Stored passkey for '" + (data.passkey?.rp_id || payload.rp_id) + "'.", false);
  refreshPasskeys();
});

async function refreshHandoffs() {
  const container = $("handoffsList");
  const badge = $("handoffCount");
  const tok = getToken();
  if (!tok) {
    badge.textContent = "unlock to view";
    container.innerHTML = '<div style="font-size:0.82rem;color:var(--muted)">Unlock with your admin token above to view pending agent handoffs and import cookies.</div>';
    return;
  }
  try {
    const resp = await fetch("/admin/handoffs", { headers: { Authorization: "Bearer " + tok } });
    if (!resp.ok) return;
    const data = await resp.json();
    const pending = (data.handoffs || []).filter(h => h.status === "pending");
    badge.textContent = pending.length + " pending";
    badge.className = pending.length ? "badge warn" : "badge";
    if (!pending.length) {
      container.innerHTML = '<div style="font-size:0.82rem;color:var(--muted)">No pending agent handoff requests. You can still import cookies manually below.</div>';
      return;
    }
    container.innerHTML = "";
    for (const h of pending) {
      const box = document.createElement("div");
      box.style.cssText = "border:1px solid var(--warn);background:rgba(210,153,34,0.08);border-radius:6px;padding:10px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap";
      const info = document.createElement("div");
      const titleEl = document.createElement("div");
      titleEl.style.fontWeight = "600";
      titleEl.textContent = h.origin + " — " + h.reason;
      const metaEl = document.createElement("div");
      metaEl.style.cssText = "font-size:0.78rem;color:var(--muted)";
      metaEl.className = "mono";
      metaEl.textContent = "session=" + h.session_id.slice(0, 8) + (h.profile ? (" profile=" + h.profile) : "");
      info.appendChild(titleEl);
      info.appendChild(metaEl);

      const actions = document.createElement("div");
      actions.style.cssText = "display:flex;gap:6px;align-items:center";
      const openLink = document.createElement("a");
      openLink.href = h.url;
      openLink.target = "_blank";
      openLink.rel = "noopener noreferrer";
      openLink.textContent = "Open Site";
      openLink.style.cssText = "padding:5px 10px;border-radius:6px;border:1px solid var(--accent);color:var(--accent);text-decoration:none;font-size:0.82rem";

      const takeoverBtn = document.createElement("button");
      takeoverBtn.type = "button";
      takeoverBtn.className = "secondary";
      takeoverBtn.textContent = "Takeover";
      takeoverBtn.addEventListener("click", () => startTakeover(h.session_id));

      const fulfillBtn = document.createElement("button");
      fulfillBtn.type = "button";
      fulfillBtn.textContent = "Fulfill";
      fulfillBtn.style.padding = "5px 10px";
      fulfillBtn.addEventListener("click", () => {
        $("ckHandoffId").value = h.id;
        $("ckOrigin").value = h.origin;
        $("ckProfile").value = h.profile || "";
        $("ckSession").value = h.session_id || "";
        $("ckUserAgent").value = navigator.userAgent || "";
        $("ckCookies").focus();
      });

      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "danger";
      dismissBtn.textContent = "Dismiss";
      dismissBtn.addEventListener("click", async () => {
        await fetch("/admin/handoffs/" + encodeURIComponent(h.id), {
          method: "DELETE",
          headers: { Authorization: "Bearer " + tok }
        });
        refreshHandoffs();
      });

      actions.appendChild(openLink);
      actions.appendChild(takeoverBtn);
      actions.appendChild(fulfillBtn);
      actions.appendChild(dismissBtn);
      box.appendChild(info);
      box.appendChild(actions);
      container.appendChild(box);
    }
  } catch (_) {}
}

$("ckUserAgent").value = navigator.userAgent || "";
$("ckClearBtn").addEventListener("click", () => {
  $("ckHandoffId").value = "";
  $("ckOrigin").value = "";
  $("ckProfile").value = "";
  $("ckSession").value = "";
  $("ckCookies").value = "";
  $("ckUserAgent").value = navigator.userAgent || "";
});

$("cookieForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const tok = getToken();
  if (!tok) { flash("Unlock with admin token first.", true); return; }
  const payload = {
    origin: $("ckOrigin").value.trim(),
    cookies: $("ckCookies").value.trim(),
    profile: $("ckProfile").value.trim() || null,
    session_id: $("ckSession").value.trim() || null,
    user_agent: $("ckUserAgent").value.trim() || null,
    handoff_id: $("ckHandoffId").value.trim() || null,
  };
  const resp = await fetch("/admin/cookies", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + tok },
    body: JSON.stringify(payload)
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { flash(data.error || "Cookie import failed", true); return; }
  $("ckCookies").value = "";
  $("ckHandoffId").value = "";
  flash("Imported " + data.imported_count + " cookie(s) cleanly (values never echoed).", false);
  refreshHandoffs();
});

async function deleteSecret(handle) {
  const tok = getToken();
  if (!tok) { flash("Unlock with admin token before revoking secrets.", true); return; }
  const resp = await fetch("/admin/secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + tok },
    body: JSON.stringify({ action: "delete", handle })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { flash(data.error || "Delete failed", true); return; }
  flash("Revoked secret '" + handle + "'.", false);
  refreshAll();
}

$("addForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const tok = getToken();
  if (!tok) { flash("Unlock with admin token first.", true); return; }
  const handle = $("handle").value.trim();
  const kind = $("kind").value;
  let value = $("value").value.trim();
  const origins = $("origins").value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  const ttlRaw = $("ttl").value;
  const ttl_secs = ttlRaw ? parseInt(ttlRaw, 10) : null;
  const ephemeral = $("ephemeral").checked;

  const resp = await fetch("/admin/secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + tok },
    body: JSON.stringify({ action: "put", handle, kind, value, allowed_origins: origins, ttl_secs, ephemeral })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { flash(data.error || "Failed to store secret", true); return; }
  $("value").value = "";
  flash("Stored secret '" + handle + "' (" + kind + ").", false);
  refreshAll();
});

function deriveOriginAndHandle(rawUrl, kind) {
  try {
    const candidate = rawUrl.includes("://") ? rawUrl.trim() : ("https://" + rawUrl.trim());
    const u = new URL(candidate);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const isDefaultPort = (u.protocol === "http:" && u.port === "80") || (u.protocol === "https:" && u.port === "443");
    const origin = u.protocol + "//" + u.hostname.toLowerCase() + (u.port && !isDefaultPort ? (":" + u.port) : "");
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    const slug = host.replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "site";
    const suffix = kind === "totp" ? "2fa" : "pass";
    return { origin, handle: slug + "_" + suffix };
  } catch (_) {
    return null;
  }
}

$("pasteUrl").addEventListener("input", () => {
  const derived = deriveOriginAndHandle($("pasteUrl").value, $("kind").value);
  if (!derived) return;
  $("origins").value = derived.origin;
  if (!$("handle").value || /_(pass|2fa)$/.test($("handle").value)) {
    $("handle").value = derived.handle;
  }
});

async function startTakeover(sessionId) {
  const tok = getToken();
  if (!tok) { flash("Unlock with your admin token first.", true); return; }
  const sid = (sessionId || "").trim();
  if (!sid) { flash("Enter a Chromium session_id first.", true); return; }
  const out = $("tkResult");
  out.textContent = "Starting on-demand noVNC viewer…";
  try {
    const resp = await fetch("/admin/sessions/" + encodeURIComponent(sid) + "/takeover", {
      method: "POST",
      headers: { Authorization: "Bearer " + tok },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      out.textContent = "";
      flash("Takeover failed: " + (data.error || resp.status), true);
      return;
    }
    const url = data.takeover_url || data.relative_url;
    out.innerHTML = "";
    const a = document.createElement("a");
    a.href = url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = "Open Takeover Session (single-use link)";
    a.style.cssText = "color:var(--accent);font-weight:600";
    out.appendChild(a);
    const meta = document.createElement("span");
    meta.style.cssText = "margin-left:8px;color:var(--muted)";
    meta.textContent = "(expires in " + (data.max_ttl_secs || 900) + "s, idle " + (data.idle_timeout_secs || 300) + "s)";
    out.appendChild(meta);
    flash("Takeover link ready (single-use).", false);
  } catch (e) {
    out.textContent = "";
    flash("Takeover request failed.", true);
  }
}

$("tkStartBtn").addEventListener("click", () => startTakeover($("tkSessionId").value));
$("refreshBtn").addEventListener("click", refreshAll);
syncAuthUi();
refreshAll();
</script>
</body>
</html>
"##;

const EXTENSION_FILES: &[(&str, &[u8])] = &[
    (
        "browserd-extension/manifest.json",
        include_bytes!("../extension/manifest.json"),
    ),
    (
        "browserd-extension/popup.html",
        include_bytes!("../extension/popup.html"),
    ),
    (
        "browserd-extension/popup.js",
        include_bytes!("../extension/popup.js"),
    ),
    (
        "browserd-extension/options.html",
        include_bytes!("../extension/options.html"),
    ),
    (
        "browserd-extension/options.js",
        include_bytes!("../extension/options.js"),
    ),
    (
        "browserd-extension/styles.css",
        include_bytes!("../extension/styles.css"),
    ),
    (
        "browserd-extension/README.md",
        include_bytes!("../extension/README.md"),
    ),
    (
        "browserd-extension/icons/icon16.png",
        include_bytes!("../extension/icons/icon16.png"),
    ),
    (
        "browserd-extension/icons/icon32.png",
        include_bytes!("../extension/icons/icon32.png"),
    ),
    (
        "browserd-extension/icons/icon48.png",
        include_bytes!("../extension/icons/icon48.png"),
    ),
    (
        "browserd-extension/icons/icon128.png",
        include_bytes!("../extension/icons/icon128.png"),
    ),
];

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Build an uncompressed (Store, method 0) ZIP archive containing the clean
/// unpacked MV3 extension files (never any secrets or runtime state).
pub fn extension_zip_bytes() -> Vec<u8> {
    const DOS_TIME: u16 = 0;
    const DOS_DATE: u16 = 0x5421; // 2022-01-01
    const UTF8_FLAG: u16 = 0x0800;

    let mut out = Vec::with_capacity(32 * 1024);
    let mut central_dir = Vec::with_capacity(2048);

    for &(name, data) in EXTENSION_FILES {
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let data_len = data.len() as u32;
        let crc = crc32_ieee(data);
        let local_offset = out.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 (stored)
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory file header
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method 0 (stored)
        central_dir.extend_from_slice(&DOS_TIME.to_le_bytes());
        central_dir.extend_from_slice(&DOS_DATE.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let entry_count = EXTENSION_FILES.len() as u16;

    out.extend_from_slice(&central_dir);

    // End of central directory record
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out
}
