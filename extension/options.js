"use strict";

const STORAGE_KEYS = {
  serverUrl: "browserd_server_url",
  adminToken: "browserd_admin_token",
};

const $ = (id) => document.getElementById(id);

function setStatus(message, kind) {
  const el = $("statusMsg");
  el.textContent = message;
  el.className = kind ? `msg ${kind}` : "msg";
}

function setBadge(text, kind) {
  const el = $("connBadge");
  el.textContent = text;
  el.className = kind ? `badge ${kind}` : "badge";
}

function normalizeServerUrl(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed) {
    throw new Error("Enter a browserd URL first.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_) {
    throw new Error("Invalid URL. Include http:// or https:// (e.g. http://192.168.68.60:8420).");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("URL must use http:// or https://.");
  }
  // Strip trailing slashes and any accidental /ui suffix.
  let base = `${parsed.protocol}//${parsed.host}${parsed.pathname}`.replace(/\/+$/, "");
  if (base.endsWith("/ui")) {
    base = base.slice(0, -3);
  }
  return base;
}

async function loadSettings() {
  const stored = await chrome.storage.local.get([
    STORAGE_KEYS.serverUrl,
    STORAGE_KEYS.adminToken,
  ]);
  if (stored[STORAGE_KEYS.serverUrl]) {
    $("serverUrl").value = stored[STORAGE_KEYS.serverUrl];
  }
  if (stored[STORAGE_KEYS.adminToken]) {
    $("adminToken").value = stored[STORAGE_KEYS.adminToken];
  }
}

async function saveSettings() {
  const serverUrl = normalizeServerUrl($("serverUrl").value);
  const adminToken = $("adminToken").value.trim();
  if (!adminToken) {
    throw new Error("Enter your BROWSERD_ADMIN_TOKEN.");
  }
  await chrome.storage.local.set({
    [STORAGE_KEYS.serverUrl]: serverUrl,
    [STORAGE_KEYS.adminToken]: adminToken,
  });
  $("serverUrl").value = serverUrl;
  return { serverUrl, adminToken };
}

async function testConnection() {
  setStatus("", "");
  setBadge("testing...", "");
  $("testBtn").disabled = true;
  try {
    const serverUrl = normalizeServerUrl($("serverUrl").value);
    const adminToken = $("adminToken").value.trim();
    if (!adminToken) {
      throw new Error("Enter your BROWSERD_ADMIN_TOKEN before testing.");
    }

    const resp = await fetch(`${serverUrl}/admin/status`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${adminToken}`,
      },
    });

    if (resp.status === 401 || resp.status === 403) {
      setBadge("auth failed", "err");
      setStatus("Reached browserd, but BROWSERD_ADMIN_TOKEN was rejected (HTTP 401).", "err");
      return;
    }

    if (!resp.ok) {
      setBadge(`HTTP ${resp.status}`, "err");
      setStatus(`browserd returned HTTP ${resp.status}. Check the URL and daemon logs.`, "err");
      return;
    }

    const data = await resp.json().catch(() => ({}));
    const version = data.version ? `v${data.version}` : "online";
    setBadge(`connected • ${version}`, "ok");
    setStatus(`Connected to browserd (${version}) — admin token verified.`, "ok");
  } catch (err) {
    setBadge("unreachable", "err");
    setStatus(err && err.message ? err.message : "Could not reach browserd.", "err");
  } finally {
    $("testBtn").disabled = false;
  }
}

$("settingsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  setStatus("", "");
  try {
    await saveSettings();
    setStatus("Settings saved locally. Click 'Test Connection' to verify.", "ok");
  } catch (err) {
    setStatus(err && err.message ? err.message : "Failed to save settings.", "err");
  }
});

$("testBtn").addEventListener("click", () => {
  testConnection();
});

$("clearBtn").addEventListener("click", async () => {
  await chrome.storage.local.remove([
    STORAGE_KEYS.serverUrl,
    STORAGE_KEYS.adminToken,
  ]);
  $("serverUrl").value = "";
  $("adminToken").value = "";
  setBadge("cleared", "");
  setStatus("Saved settings cleared from chrome.storage.local.", "warn");
});

loadSettings();
