"use strict";

const STORAGE_KEYS = {
  serverUrl: "browserd_server_url",
  adminToken: "browserd_admin_token",
  lastProfile: "browserd_last_profile",
};

const PROFILE_RE = /^[A-Za-z0-9_-]{1,64}$/;

const $ = (id) => document.getElementById(id);

const state = {
  serverUrl: "",
  adminToken: "",
  tabUrl: "",
  origin: "",
  cookies: [],
  handoffs: [],
  profiles: [],
  selectedTarget: "adhoc", // "handoff:<id>" or "adhoc"
};

function setStatus(message, kind) {
  const el = $("statusMsg");
  el.textContent = message;
  el.className = kind ? `msg ${kind}` : "msg";
}

function canonicalOrigin(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return null;
    }
    const isDefaultPort =
      (u.protocol === "http:" && u.port === "80") ||
      (u.protocol === "https:" && u.port === "443");
    const port = u.port && !isDefaultPort ? `:${u.port}` : "";
    return `${u.protocol}//${u.hostname.toLowerCase()}${port}`;
  } catch (_) {
    return null;
  }
}

function originsMatch(handoffOrigin, tabOrigin) {
  const a = canonicalOrigin(handoffOrigin);
  const b = canonicalOrigin(tabOrigin);
  if (!a || !b) return false;
  return a === b;
}

function serializeCookiesForBrowserd(cookies) {
  return cookies.map((c) => {
    const item = {
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path || "/",
      secure: Boolean(c.secure),
      httpOnly: Boolean(c.httpOnly),
      hostOnly: Boolean(c.hostOnly),
    };
    if (c.sameSite) {
      item.sameSite = c.sameSite;
    }
    if (typeof c.expirationDate === "number" && c.expirationDate > 0) {
      item.expirationDate = c.expirationDate;
    }
    return item;
  });
}

function updateSendButtonState() {
  const btn = $("sendBtn");
  const hasOriginAndCookies = Boolean(state.origin) && state.cookies.length > 0;
  if (!hasOriginAndCookies) {
    btn.disabled = true;
    return;
  }
  if (state.selectedTarget === "adhoc") {
    const prof = $("profileInput").value.trim();
    btn.disabled = !PROFILE_RE.test(prof);
    btn.textContent = prof
      ? `Send ${state.cookies.length} Cookie${state.cookies.length === 1 ? "" : "s"} to "${prof}"`
      : "Enter a Profile Name";
  } else {
    btn.disabled = false;
    btn.textContent = `Send ${state.cookies.length} Cookie${state.cookies.length === 1 ? "" : "s"} to browserd`;
  }
}

function renderTargets() {
  const container = $("targetsContainer");
  container.textContent = "";

  const matched = [];
  const other = [];
  for (const h of state.handoffs) {
    if (originsMatch(h.origin, state.origin)) {
      matched.push(h);
    } else {
      other.push(h);
    }
  }

  const orderedHandoffs = [...matched, ...other];
  const badge = $("handoffBadge");
  if (matched.length > 0) {
    badge.textContent = `${matched.length} matched`;
    badge.className = "badge ok";
  } else if (orderedHandoffs.length > 0) {
    badge.textContent = `${orderedHandoffs.length} pending`;
    badge.className = "badge warn";
  } else {
    badge.textContent = "no pending handoffs";
    badge.className = "badge";
  }

  const makeOption = ({ value, title, badgeText, badgeKind, detail, isMatched }) => {
    const label = document.createElement("label");
    label.className = "target-option";
    if (isMatched) label.classList.add("matched");
    if (state.selectedTarget === value) label.classList.add("selected");

    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "handoffTarget";
    radio.value = value;
    radio.checked = state.selectedTarget === value;
    radio.addEventListener("change", () => {
      state.selectedTarget = value;
      renderTargets();
      updateSendButtonState();
    });

    const body = document.createElement("div");
    body.className = "target-body";

    const titleEl = document.createElement("div");
    titleEl.className = "target-title";
    const titleSpan = document.createElement("span");
    titleSpan.textContent = title;
    titleEl.appendChild(titleSpan);

    if (badgeText) {
      const b = document.createElement("span");
      b.className = badgeKind ? `badge ${badgeKind}` : "badge";
      b.textContent = badgeText;
      titleEl.appendChild(b);
    }

    body.appendChild(titleEl);

    if (detail) {
      const detailEl = document.createElement("div");
      detailEl.className = "target-detail mono";
      detailEl.textContent = detail;
      body.appendChild(detailEl);
    }

    label.appendChild(radio);
    label.appendChild(body);
    return label;
  };

  for (const h of orderedHandoffs) {
    const isMatched = originsMatch(h.origin, state.origin);
    const sidShort = (h.session_id || "").slice(0, 8);
    const metaParts = [];
    if (h.reason) metaParts.push(h.reason);
    if (h.profile) metaParts.push(`profile=${h.profile}`);
    if (sidShort) metaParts.push(`session=${sidShort}`);

    container.appendChild(
      makeOption({
        value: `handoff:${h.id}`,
        title: h.origin || "Pending handoff",
        badgeText: isMatched ? "matched handoff" : "other origin",
        badgeKind: isMatched ? "ok" : "warn",
        detail: metaParts.join(" • "),
        isMatched,
      })
    );
  }

  container.appendChild(
    makeOption({
      value: "adhoc",
      title: "Ad-hoc profile push",
      badgeText: state.profiles.length ? `${state.profiles.length} saved` : null,
      badgeKind: "",
      detail: "Persist cookies directly into an encrypted named profile",
      isMatched: false,
    })
  );

  $("adhocProfileBox").classList.toggle("hidden", state.selectedTarget !== "adhoc");
}

function populateProfileSuggestions() {
  const datalist = $("profileSuggestions");
  datalist.textContent = "";
  for (const name of state.profiles) {
    const opt = document.createElement("option");
    opt.value = name;
    datalist.appendChild(opt);
  }
}

async function fetchDaemonState() {
  const headers = {
    Authorization: `Bearer ${state.adminToken}`,
  };

  const [handoffsResp, profilesResp] = await Promise.all([
    fetch(`${state.serverUrl}/admin/handoffs`, { headers }),
    fetch(`${state.serverUrl}/admin/profiles`, { headers }).catch(() => null),
  ]);

  if (handoffsResp.status === 401 || handoffsResp.status === 403) {
    throw new Error("Admin token rejected (HTTP 401). Check Extension Settings.");
  }
  if (!handoffsResp.ok) {
    throw new Error(`browserd returned HTTP ${handoffsResp.status} for /admin/handoffs.`);
  }

  const handoffsData = await handoffsResp.json().catch(() => ({}));
  state.handoffs = (handoffsData.handoffs || []).filter((h) => h.status === "pending");

  if (profilesResp && profilesResp.ok) {
    const profilesData = await profilesResp.json().catch(() => ({}));
    state.profiles = Array.isArray(profilesData.profiles) ? profilesData.profiles : [];
  } else {
    state.profiles = [];
  }

  // Auto-select the first pending handoff matching the active tab's origin.
  const matched = state.handoffs.find((h) => originsMatch(h.origin, state.origin));
  state.selectedTarget = matched ? `handoff:${matched.id}` : "adhoc";

  populateProfileSuggestions();
  renderTargets();
  updateSendButtonState();
}

async function sendCookies() {
  setStatus("", "");
  const btn = $("sendBtn");
  btn.disabled = true;
  btn.textContent = "Sending...";

  try {
    const payload = {
      origin: state.origin,
      cookies: serializeCookiesForBrowserd(state.cookies),
      user_agent: navigator.userAgent || null,
    };

    let targetLabel = "";
    if (state.selectedTarget.startsWith("handoff:")) {
      const hid = state.selectedTarget.slice("handoff:".length);
      const handoff = state.handoffs.find((h) => h.id === hid);
      payload.handoff_id = hid;
      if (handoff && handoff.session_id) {
        payload.session_id = handoff.session_id;
      }
      if (handoff && handoff.profile) {
        payload.profile = handoff.profile;
      }
      targetLabel = handoff && handoff.profile
        ? `handoff fulfilled (profile "${handoff.profile}")`
        : "handoff fulfilled";
    } else {
      const profile = $("profileInput").value.trim();
      if (!PROFILE_RE.test(profile)) {
        throw new Error("Profile name must be 1–64 chars (letters, digits, '-' or '_').");
      }
      payload.profile = profile;
      targetLabel = `profile "${profile}"`;
      await chrome.storage.local.set({ [STORAGE_KEYS.lastProfile]: profile });
    }

    const resp = await fetch(`${state.serverUrl}/admin/cookies`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${state.adminToken}`,
      },
      body: JSON.stringify(payload),
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Cookie import failed (HTTP ${resp.status}).`);
    }

    const count = typeof data.imported_count === "number" ? data.imported_count : state.cookies.length;
    setStatus(`Sent ${count} cookie${count === 1 ? "" : "s"} to browserd — ${targetLabel}.`, "ok");

    // Refresh pending handoffs list so fulfilled handoff disappears immediately.
    await fetchDaemonState().catch(() => {});
  } catch (err) {
    setStatus(err && err.message ? err.message : "Failed to send cookies.", "err");
    updateSendButtonState();
  }
}

async function init() {
  const openOptions = () => chrome.runtime.openOptionsPage();
  $("openOptionsBtn").addEventListener("click", openOptions);
  $("setupOpenOptionsBtn").addEventListener("click", openOptions);
  $("sendBtn").addEventListener("click", sendCookies);
  $("profileInput").addEventListener("input", updateSendButtonState);

  const stored = await chrome.storage.local.get([
    STORAGE_KEYS.serverUrl,
    STORAGE_KEYS.adminToken,
    STORAGE_KEYS.lastProfile,
  ]);
  state.serverUrl = (stored[STORAGE_KEYS.serverUrl] || "").trim().replace(/\/+$/, "");
  state.adminToken = (stored[STORAGE_KEYS.adminToken] || "").trim();

  if (!state.serverUrl || !state.adminToken) {
    $("setupView").classList.remove("hidden");
    return;
  }

  $("mainView").classList.remove("hidden");
  if (stored[STORAGE_KEYS.lastProfile]) {
    $("profileInput").value = stored[STORAGE_KEYS.lastProfile];
  }

  // 1. Inspect active tab and read cookies for its URL.
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0];
    const origin = tab && tab.url ? canonicalOrigin(tab.url) : null;
    if (!origin) {
      $("tabOrigin").textContent = "Unsupported tab";
      $("tabCookieSummary").textContent = "Switch to an http:// or https:// tab to send cookies.";
      $("cookieCountBadge").textContent = "0 cookies";
      $("cookieCountBadge").className = "badge warn";
      $("handoffBadge").textContent = "—";
      renderTargets();
      updateSendButtonState();
      return;
    }

    state.tabUrl = tab.url;
    state.origin = origin;
    $("tabOrigin").textContent = origin;

    const cookieQuery = { url: tab.url };
    if (tab.cookieStoreId) {
      cookieQuery.storeId = tab.cookieStoreId;
    }
    state.cookies = await chrome.cookies.getAll(cookieQuery);

    const httpOnlyCount = state.cookies.filter((c) => c.httpOnly).length;
    const secureCount = state.cookies.filter((c) => c.secure).length;
    $("cookieCountBadge").textContent = `${state.cookies.length} cookie${state.cookies.length === 1 ? "" : "s"}`;
    $("cookieCountBadge").className = state.cookies.length > 0 ? "badge ok" : "badge warn";
    $("tabCookieSummary").textContent = state.cookies.length > 0
      ? `${httpOnlyCount} HttpOnly • ${secureCount} Secure • UA included (values never shown)`
      : "No cookies found for this origin.";
  } catch (err) {
    setStatus(err && err.message ? err.message : "Failed to inspect active tab cookies.", "err");
    updateSendButtonState();
    return;
  }

  // 2. Fetch pending handoffs and existing profiles from browserd.
  try {
    await fetchDaemonState();
  } catch (err) {
    $("handoffBadge").textContent = "offline";
    $("handoffBadge").className = "badge err";
    setStatus(err && err.message ? err.message : "Could not connect to browserd.", "err");
    renderTargets();
    updateSendButtonState();
  }
}

init();
