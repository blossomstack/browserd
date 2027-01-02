# browserd

A lightweight, **zero-Chromium**, first-principles browser-use daemon in **Rust** built specifically for AI agents (designed for `homelab2.local`, ~20 MB idle RAM).

## Core Design Principles

- **Zero Chromium, zero pixel rendering, zero noVNC takeover:** Purely structured semantic interaction for AI agents.
- **Lightweight:** Single compiled Rust binary with `reqwest` (`rustls-tls`) + `scraper` (`html5ever`) + `tokio-tungstenite` (pure Rust CDP) + `axum`.
- **Three-Tier Pluggable `BrowserBackend`:**
  - **Tier 0 (`http`):** Native Rust HTTP + DOM + per-session cookie jar (~5 MB RAM, ~50 ms fetches).
  - **Tier 1 (`lightpanda`):** Zig+V8 CDP over WebSocket directly from Rust (zero Node/Python dependency), with **on-demand process spawn + idle auto-reaper** (0 MB RAM when idle) or remote/Docker CDP endpoint (`ws://lightpanda:9222`).
  - **Tier 2 (`chromium`, opt-in):** On-demand headed Chromium + `Xvfb` sidecar (`browserd-chromium-launcher`) for anti-bot resilience. Idles at ~5 MB RAM (no `Xvfb` or `chromium` running until requested), enforces `max_sessions` cap (default `2`), proxies CDP over a single internal port (`/cdp/{id}`), and reaps process groups cleanly on close/idle.
  - **Automatic Escalation (`auto`):** Starts on fast Tier-0; automatically escalates to Tier-1 when a page is an unhydrated SPA shell (e.g., `<div id="root"></div>` or `<noscript>Enable JavaScript</noscript>`) and carries cookies over seamlessly. (`chromium` is strictly opt-in via explicit `engine = "chromium"` or `[domains."..."]` routing.)
- **Zero-Leak Origin-Bound Secret & TOTP Broker:** Users store passwords and TOTP seeds; the LLM **never** sees plaintext and prompt injection cannot exfiltrate them to another origin.
- **Encrypted Persistent Session Profiles:** Named profiles (`profiles/<name>.enc`) encrypted with Argon2id + AES-256-GCM survive restarts and seamlessly hand off cookies between Tier-0 and Tier-1.

## Architecture

```text
src/
├── main.rs        # CLI entrypoint (HTTP/MCP server + idle reaper + --mcp-stdio mode)
├── config.rs      # config.toml loader & per-domain profile resolver (engine, UA, headers, init_scripts, block_resource_types, proxy)
├── backend.rs     # BrowserBackend trait, Tier0HttpBackend, HybridBackend (auto Tier-0 -> Tier-1 escalation)
├── cdp.rs         # Pure-Rust WebSocket CDP client (tokio-tungstenite) + LightpandaProcessManager (on-demand spawn + idle reaper)
├── cdp_page.rs    # Shared CDP engine helpers: live-guarded secret fill, in-page submission guard, request interceptor
├── nav_guard.rs   # Chromium browser-level check: aborts navigations carrying a filled secret elsewhere
├── lightpanda.rs  # Tier-1 LightpandaBackend implementing BrowserBackend over CDP
├── chromium.rs    # Opt-in Tier-2 ChromiumBackend + ChromiumLauncherManager over sidecar CDP proxy
├── bin/
│   └── chromium_launcher.rs # On-demand headed Chromium + Xvfb sidecar launcher (~5 MB idle RAM)
├── session_jar.rs # Shared Tier-0/Tier-1 cookie jar + encrypted profile persistence (<data_dir>/profiles/<name>.enc)
├── distiller.rs   # Semantic DOM Distiller -> compact @1/@2 action tree + clean readable text
├── secrets.rs     # Argon2id + AES-256-GCM vault, 3-guard origin check, RFC 6238 TOTP, SecretScrubber
├── server.rs      # Axum REST API + MCP JSON-RPC 2.0 (/mcp & --mcp-stdio) + admin secret endpoint
└── error.rs       # Typed errors mapped to HTTP status codes
```

## Security Model (Zero-Leak Secret & TOTP Broker)

1. **Encrypted at rest:** Persistent secrets and named session profiles (`profiles/<name>.enc`) are encrypted with **Argon2id** key derivation (random 16-byte salt) + **AES-256-GCM** (random 12-byte nonce), written atomically with `0600` permissions.
2. **3-Guard Origin-Bound Injection (`fill_secret` — enforced identically on Tier-0 AND Tier-1 CDP):**
   - **Guard 1:** Secret exists and is not expired.
   - **Guard 2:** Current page origin (`scheme://host[:port]`) matches the secret's `allowed_origins`.
   - **Guard 3:** If the target input is inside a `<form>`, the resolved `<form action>` origin **also** matches `allowed_origins` (blocks `<form action="https://evil.com/steal">` even on a same-origin page).
   - **Live re-check (Lightpanda & Chromium):** the CDP engines re-verify the live `location.origin`, the element's type and its form's action origin against the snapshot inside the same `Runtime.evaluate` that sets the value, so a JS redirect or re-render after the snapshot cannot steer a secret elsewhere. The `formaction` of every element owned by the form (including buttons outside it joined via `form="id"`) must target the same origin too, and `javascript:`/`data:` targets are rejected. Any mismatch returns **`403 Forbidden`** and the value is not set.
   - **Submission check (Lightpanda & Chromium):** `click` on a submit button and `submit` are refused with **`403`** when the form holds a `fill_secret`-filled field and the submission would go to a different origin than the one that field was approved for (the button's `formaction` if it has one, else the form's `action`; an empty value means the page URL), e.g. a submit button injected after the fill.
   - **Submissions browserd doesn't start (Lightpanda & Chromium):** a guard script registered with `Page.addScriptToEvaluateOnNewDocument` when the session starts (before the first navigation) runs before any page script in every document, child frames included. It adds capturing `submit` and `formdata` listeners on `window`, which page JS can't remove. `formdata` fires for every submission, including `form.submit()` called from any frame's realm and after every page `submit` handler, so a form re-pointed by a later handler is caught there too. So the Enter key, page JS calling `requestSubmit(btn)`, `btn.click()` or `form.submit()`, and auto-submit on the fill's own input events all get the same check. A mismatching submission is cancelled before it leaves the page (at `formdata`, which can't be cancelled, its data is emptied and the request is marked so the browser-level check below aborts it). The fills of same-origin parent frames and of the opener count in every frame, so a filled field moved into a form in a same-origin iframe or popup is still recognised there. The next action (or the `fill_secret` that triggered it) returns **`403`**; the message doesn't name the origin, because the page may have chosen it.
     - **Chromium: isolated world + browser-level check.** The guard runs in a CDP isolated world (`worldName`), which shares the DOM but not JS globals or prototypes with the page: page script can't see, call, replace, delete or pre-plant the guard, or patch anything it uses, and every guarded action (`fill_secret`, `click`, `submit`, `click_at`, screenshot masking) evaluates in that world. A document where the guard isn't installed fails closed (`403`) instead of installing it late. Browser-level `Target.setAutoAttach` (flatten, `waitForDebuggerOnStart`) registers the guard in every popup before it runs. Behind the in-page guard, once a secret is filled, browser-level `Fetch` interception checks **every navigation request of every target** (the page, its frames and popups) before it leaves: one carrying a filled secret (raw, percent- or form-encoded, in the URL or body) to an origin that secret wasn't approved for is aborted without navigating, as is one with an unreadable body (e.g. a file upload) to an origin no secret was approved for. This catches what the in-page listeners can't see: forms inside shadow roots (open, closed or declarative), a form moved into a `window.open("")` popup whose `about:blank` document the page scripted before its guard could be installed, and any realm's native `submit()`.
     - **Lightpanda: main world.** The guard runs in the page's own JS world. It also wraps `HTMLFormElement.prototype.submit` in every frame (each call checks with the form's own document) and `attachShadow` (to listen on every shadow root). It captures the natives it relies on when it is installed, so common prototype patching doesn't switch it off, but a determined script can still defeat it (e.g. with natives from a realm created before it), and the wrappers are visible to a site that inspects them. Forms in declarative shadow roots aren't covered there.
   - **Page-level fallback:** once a secret is filled in a document, a submission is also refused if it carries a non-empty `password` field to an origin no filled secret was approved for, or if any field it submits (hidden ones included) holds a filled secret value approved for another origin. This covers fields a framework re-renders as new nodes or copies into hidden inputs. An unrelated form with an empty password field is not affected.
   - **Not covered: exfiltration by script.** Page JS on an approved origin can always read the field. It can send the value by `fetch`, XHR, `sendBeacon`, a WebSocket or an image/script/other subresource URL, none of which are guarded, or transform it (e.g. base64) before putting it in a navigation (only raw, percent- and form-encoded copies are recognised). On Chromium that is what's left; on Lightpanda the guard itself can also be defeated, and plain navigations (`location`, `window.open(url)`) with the value aren't checked. The only real protection against hostile script is to fill secrets only on origins you trust (`allowed_origins`). A blocked submission followed by a navigation is not reported.
3. **Built-in RFC 6238 TOTP:** `kind: "totp"` entries compute live 6-digit HMAC-SHA1 codes on the fly inside the broker.
4. **DOM Snapshot Redaction:** `distiller.rs` **never** emits `.value` for `type="password"` inputs or any input populated via `fill_secret`.
5. **Outbound `SecretScrubber`:** Every REST and MCP response (plus error messages) scrubs active secret values (and live TOTP codes) across **raw**, **URL-encoded**, and **Base64-encoded** forms, replacing them with `[REDACTED]`. The one exception is screenshot image data (`data_base64` / MCP `image` blocks): it is pixels, not text, and scrubbing base64 would corrupt it. Screenshots are kept secret-safe by masking instead (item 6).
6. **Screenshot masking (Chromium `screenshot`):** right before `Page.captureScreenshot`, browserd masks:
   - every `type="password"` input (by attribute or live `type`);
   - every element a `fill_secret` went into, even if page JS has since switched it to `type="text"`;
   - every input or textarea holding a filled secret value (re-rendered copies), every `contenteditable` whose text holds one, and the parent of every text node that equals a filled value or contains one of 8+ characters (e.g. a "show password" mirror or a confirmation page echoing it);
   - split-box code widgets: a group of 3+ sibling inputs of `maxlength` 1-2 holding a filled field, or the nearest visible container of a filled field that isn't visible itself (the usual hidden input behind per-digit boxes).

   This covers the main document, open and closed shadow roots (closed ones are found over CDP, `DOM.getDocument` with `pierce`, and handed to the guard), and same-origin frames. Masking, verifying and unmasking all run in the guard's isolated world, so page script can neither reach nor fake the verify step. Each element gets inline `!important` styles that make its text, caret and dots transparent over an opaque grey box, plus a `::selection` override. `getComputedStyle` verifies the result.
   - **Verified after the capture:** a `MutationObserver` watches every scanned root from masking until a verify step that runs after `Page.captureScreenshot` and before unmasking. If the page removed or overrode a mask, or added secret content (e.g. a new node with the value), at any point in between, the image is discarded and the call returns `403`. That holds even if the page undid the change before the verify step: mutation records are delivered before the page can render again.
   - **Fails closed:** if masking fails or can't be verified, no screenshot is taken (`403`).
   - **Always restored:** the original inline styles are put back afterwards, even if the capture or verify step fails, or the client disconnects mid-request (the sequence runs in its own task).
   - Image data is never logged.

   **Not covered:** cross-origin frames can't be reached (browserd never fills secrets into them). Also not covered: secrets a page draws into a `<canvas>` or image; a copy put into another field only by setting its `.value` property and removed again before the verify step (no DOM mutation); and a code split across per-digit boxes with no filled field among or behind them. Script on an approved origin is trusted, as for the submission guard. To be safe, don't screenshot right after a TOTP `fill_secret` into a custom code widget.

## Usage

### Run HTTP + MCP Server

```bash
export BROWSERD_ADMIN_TOKEN="super-secret-admin-token"
export BROWSERD_VAULT_PATH="./secrets.vault.json"
export BROWSERD_VAULT_PASSPHRASE="vault-master-passphrase"

cargo run --release -- --bind 127.0.0.1:8787
```

### Run MCP over stdio

```bash
cargo run --release -- --mcp-stdio
```

### REST API & Web UI

- `GET /ui` — Embedded zero-build secret-sharing, cookie handoff & status web console (admin bearer token stored only in `sessionStorage`)
- `GET /ui/browserd-extension.zip` — Downloadable unpacked MV3 Chrome extension bundle for 1-click cookie & User-Agent handoff
- `GET /health`
- `GET /admin/status` (Bearer-protected)
- `GET /admin/profiles` (Bearer-protected — lists existing encrypted profile names, metadata only)
- `POST /sessions` (optional `{ "profile": "my-profile", "engine": "auto"|"http"|"lightpanda"|"chromium", "grant": "sbt_..." }`) → `{ "session_id": "..." }` (includes `"grant_expires_at"` when grant-backed)
- `DELETE /sessions/{id}`
- `POST /sessions/{id}/navigate` `{ "url": "https://example.com" }`
- `GET /sessions/{id}/snapshot`
- `POST /sessions/{id}/click` `{ "ref": "@1" }`
- `POST /sessions/{id}/fill` `{ "ref": "@2", "value": "alice@example.com" }`
- `POST /sessions/{id}/fill_secret` `{ "ref": "@3", "secret_handle": "site_pass" }`
- `POST /admin/sessions/{id}/takeover` (Bearer-protected admin — starts on-demand loopback `x11vnc` for a Chromium session and returns a short-lived single-use `/takeover/<token>/` URL)
- `GET /takeover/{token}/` — Mobile-friendly (iPhone Safari `100dvh` / `viewport-fit=cover`, Keyboard toggle, Paste drawer, 44px+ **Done — Resume Agent** button) single-use noVNC human takeover page; proxies WebSocket at `/takeover/{token}/ws` and static noVNC assets at `/takeover/{token}/novnc/*` with `Cache-Control: no-store`. Rejects unknown tokens with `404` and claimed/expired/used tokens with `410`, as an HTML page stating why (not found, expired, already used, replaced by a newer link, or session closed/reaped). While active, agent browser actions return `409 Conflict` (`TAKEOVER_ACTIVE`).
  - **Lifetimes:** an unopened link lasts `chromium.takeover_token_ttl_secs` (`BROWSERD_TAKEOVER_TOKEN_TTL_SECS`, default 15 min). Once opened, the takeover ends after `takeover_idle_timeout_secs` without input or `takeover_max_ttl_secs` after opening. The session idle reaper never reaps a session while its takeover is pending or active; when the takeover ends, the session gets a fresh idle window.
  - **Link previews:** `HEAD`, browser prefetch, and known unfurl bots (Slackbot, Twitterbot, facebookexternalhit/iMessage, TelegramBot, WhatsApp, Discordbot, Googlebot, …) get a static page with no secrets and **do not** use up the token. A spoofed user-agent can only skip redemption; it never grants access.
  - **Audit log:** every page / WebSocket / Done attempt is logged (target `browserd::takeover_audit`) with timestamp, method, remote IP, `X-Forwarded-For`, user-agent and result. The token is never logged.
- `POST /takeover/{token}/done` — Stops `x11vnc`, syncs cookies back into the session jar / encrypted profile, invalidates the token, and resumes agent control.
- `GET /v1/sessions/{id}/downloads/{filename}` (Bearer-protected admin **only**, `Cache-Control: no-store`, strict filename validation + `O_NOFOLLOW`, 20 MiB cap) — Stream a file downloaded by a Chromium session (e.g. Apple `.p8`) directly to secret storage.
- `DELETE /v1/sessions/{id}/downloads/{filename}` (Bearer-protected admin **only**, `Cache-Control: no-store`) — Delete a downloaded file from the session's download directory.

MCP tools added for Chromium sessions:
- `request_human_takeover(session_id, reason?)` — Returns a single-use takeover URL (never logged). Set `server.public_url` (`BROWSERD_PUBLIC_URL`) for an absolute URL.
- `list_downloads(session_id)` — Returns metadata only (`filename`, `size_bytes`, `modified_at`, `in_progress`); **never** file contents.
- `POST /sessions/{id}/submit` `{ "ref": "@4" }`
- `POST /sessions/{id}/screenshot` (Chromium only; optional `{ "format": "jpeg"|"png", "quality": 1-100, "full_page": false }`, default JPEG quality 80, viewport only) → `{ "mime_type", "data_base64", "byte_len", "url", "viewport": { "width", "height", "device_pixel_ratio", "scroll_x", "scroll_y" }, "full_page", "image_scale", "masked_fields" }`. Password and `fill_secret` fields, and copies of filled secrets, are masked out (see Security Model item 6). A `full_page` capture of a very large page is scaled down to at most 8 million device pixels (`image_scale` = image pixels per CSS pixel). Images over **2 MiB** are rejected with `400`; use JPEG with a lower quality. Other engines return `400` (`screenshot is only supported on the chromium engine`).
- `POST /sessions/{id}/click_at` `{ "x": 120.5, "y": 300 }` (Chromium only) → `{ "ok": true, "url", "x", "y" }`. Left-clicks at **viewport CSS pixel** coordinates with real CDP mouse events (`mouseMoved` → `mousePressed` → `mouseReleased`), e.g. to click CAPTCHA image tiles or a checkbox widget. CSS pixels = image pixels / `image_scale` (1 for a viewport screenshot at `device_pixel_ratio` 1); for a `full_page` screenshot also subtract `scroll_x`/`scroll_y`. Coordinates must be finite and in `0..=16384` (`400` otherwise). The click gets the same submission check as `click`: if the element at the point (or the control of the `<label>` there) is a submit button that would send a filled secret to an unapproved origin, it returns `403` and no click is sent. Same-origin frames are checked too, with the frame's own guard, and a submission blocked in one after the click is reported as `403`. A click inside a cross-origin frame (e.g. a reCAPTCHA widget) is allowed. If Chromium had to be respawned, `click_at` returns `400` and asks for a new screenshot.
- `GET /sessions/{id}/cookies`
- `GET /secrets` → returns handles, kind, `allowed_origins`, and expiry (**never values**)
- `POST /admin/secrets` (requires `Authorization: Bearer <BROWSERD_ADMIN_TOKEN>`)

### CLI Subcommands

```bash
# Health check
browserd health --url http://homelab2.local:8420

# Share a password or TOTP secret (value can also be piped via stdin)
browserd secret add \
  --url http://homelab2.local:8420 \
  --handle gh_pass \
  --origin https://github.com \
  --ttl 1h

# List secret handles (never shows values)
browserd secret list --url http://homelab2.local:8420

# Revoke a secret
browserd secret delete --url http://homelab2.local:8420 --handle gh_pass

# Print scannable pairing QR code & URI for BrowserdKey iOS app
browserd pair-url --url http://192.168.68.52:8420

# Generate a per-client /mcp bearer token and its SHA-256 hash + config snippets
browserd token-gen --name marketing --profile blossomstack-marketing --engine http
```

### `/mcp` Per-Client Authentication, Profile & Engine Allowlists

`/mcp` (and the session/secret REST endpoints) support per-client bearer tokens with profile allowlists (`*` globs), `allow_ephemeral`, per-client `allow_engines` (`["http"]`, `["http", "auto"]`, `["*"]`), and a three-state rollout switch (`mode = "off" | "log" | "enforce"`, or env `BROWSERD_MCP_AUTH`):
- **`off`**: No auth check on `/mcp` (local dev default).
- **`log`**: Validates bearer tokens, profile allowlists, and engine allowlists; logs violations (`client` and `profile` only — **never** tokens) as warnings, and allows requests through for zero-downtime rollout.
- **`enforce`**: Rejects unauthenticated requests with **`401 Unauthorized`** and denies any profile, engine, session, cookie handoff, or secret outside the client's allowlist with **`403 Forbidden`**.

Tokens are stored only as SHA-256 hashes (`sha256:<64-hex>`) and compared in constant time. `allow_engines` defaults to `["*"]` when omitted:
- When a client with `allow_engines = ["http"]` (or `["lightpanda"]`) omits `engine` and the server default is `auto`, `session_create` resolves to that allowed engine instead of rejecting.
- Under `auto`, navigation only ever uses engines the client is allowed to use:
  - `["auto"]` by itself allows both concrete engines (`http` and `lightpanda`).
  - `["auto", "http"]` stays on Tier-0 `http` (skips SPA auto-escalation to Lightpanda) and returns **`403 Forbidden`** on per-domain `engine = "lightpanda"` routes in `enforce` mode.
  - `["auto", "lightpanda"]` skips Tier-0 `http` and routes directly to Tier-1 Lightpanda (and returns **`403 Forbidden`** on per-domain `engine = "http"` routes) in `enforce` mode.
  - In `log` mode, all disallowed engine resolutions are logged and allowed through.

Configure clients either in `config.toml`:

```toml
[mcp]
mode = "log" # switch to "enforce" after all callers send tokens

[[mcp.clients]]
name = "marketing"
token_sha256 = "sha256:<64-hex-from-token-gen>"
allowed_profiles = ["blossomstack-marketing"]
allow_ephemeral = true
allow_engines = ["http"]

[[mcp.clients]]
name = "admin"
token_sha256 = "sha256:<64-hex-from-token-gen>"
allowed_profiles = ["*"]
allow_engines = ["*"]
```

or via environment variables (ideal for `/stack-env/browserd.env`):

```bash
BROWSERD_MCP_AUTH=log
BROWSERD_MCP_CLIENTS='[{"name":"marketing","token_sha256":"sha256:...","allowed_profiles":["blossomstack-marketing"],"allow_ephemeral":true,"allow_engines":["http"]}]'
```

The existing `/admin/*` endpoints continue to use `BROWSERD_ADMIN_TOKEN`.

Allowlist details:
- `allowed_profiles` entries are globs (`*` matches any run of characters): `["cnmedia-*"]`, `["*"]`.
- `allow_ephemeral = true` lets a restricted client open sessions with no named profile (fresh cookie jar). Without it, a restricted client must name an allowed profile.
- Sessions and handoffs belong to the client that created them. Restricted clients can't touch another client's resources or ownerless ones (stdio/`off`-mode).
- The REST API (`/sessions*`, `/secrets`) uses the same mode and client tokens as `/mcp`, and also accepts the admin token as an unrestricted identity (Web UI/CLI). `GET /sessions/{id}/cookies` needs an unrestricted identity (`*` or admin). `/health` and `/ui` stay open; `/admin/*` still requires the admin token.
- Log-mode violations log client, reason, peer IP, `X-Forwarded-For` and User-Agent, never tokens.

### `secret-broker` `sbt_` Grant Introspection for Profile Access

`browserd` can optionally require or accept short-lived `sbt_` grant tokens from `secret-broker` at `session_create` (both MCP `session_create` and REST `POST /sessions`) while keeping static per-space bearer tokens for caller identity:

- **Modes (`[secret_broker].mode` or `BROWSERD_SECRET_BROKER_MODE`):**
  - `off` (default): `sbt_` grants are disabled; existing static per-client allowlists work unchanged.
  - `optional`: requests without a `grant` keep existing static-token behavior; requests with a `grant` are introspected against `secret-broker` and fail closed on any error.
  - `required`: named profile access requires a valid `sbt_` grant (fail closed). Ephemeral sessions (no profile) continue to follow `allow_ephemeral`.
- **Verification (`POST /v1/introspect`):** Sends `{ "token": "<grant>", "audience": "svc:browserd" }` authenticated with `[secret_broker].credential` (`BROWSERD_SECRET_BROKER_CREDENTIAL`). Accepts only if `active == true`, `audience == "svc:browserd"`, `claims.profile == profile`, `space == client.space_id` (canonical space ID bound to the caller's static bearer token), `expires_at` is in the future, and the client's `allowed_profiles` allowlist also permits the profile. Any non-200 response, network error, or mismatch fails closed with `403 Forbidden`.
- **Session-scoped lifetime & periodic re-introspection:** Each grant decision is bound strictly to that session (never shared across sessions or callers), the session lifetime is capped at the grant's `expires_at`, and active grant-backed sessions are re-introspected every `grant_recheck_secs` (default `300`, env `BROWSERD_SECRET_BROKER_RECHECK_SECS`). Revoked or expired grants close the session immediately; two consecutive broker-unreachable recheck failures also close it (and overdue inline requests fail closed). Raw `sbt_` tokens and broker credentials are never logged.

Example configuration:

```toml
[[mcp.clients]]
name = "random"
token_sha256 = "sha256:<64-hex-from-token-gen>"
allowed_profiles = ["work"]
space_id = "b8ywrvat"

[secret_broker]
mode = "optional" # "off" | "optional" | "required"
url = "https://secrets.lan.tthh.ca"
grant_recheck_secs = 300
```

Environment variables:

```bash
BROWSERD_SECRET_BROKER_MODE=optional
BROWSERD_SECRET_BROKER_URL=https://secrets.lan.tthh.ca
BROWSERD_SECRET_BROKER_CREDENTIAL=<svc:browserd-tool-credential>
BROWSERD_SECRET_BROKER_RECHECK_SECS=300
```

### 1-Click Chrome Extension for Cookie Handoff (`extension/`)

Zero-dependency unpacked MV3 Chromium extension (Chrome, Brave, Arc, Edge) for 1-click cookie & User-Agent handoff — including `HttpOnly`, `Secure`, `SameSite`, and `cf_clearance` cookies:
1. Download `browserd-extension.zip` directly from `/ui#handoff` (or use `extension/` from this repo) and unzip it.
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `browserd-extension` folder.
3. Open Extension **Options** once to set your `browserd` URL and `BROWSERD_ADMIN_TOKEN`, then click the toolbar icon on any logged-in tab to auto-fulfill a matching pending handoff or push cookies to a named profile in 1 click. See [`extension/README.md`](extension/README.md) for details.

### BrowserdKey iOS Companion App & Mobile Chrome Share Extension (`ios/`)

Open `ios/BrowserdKey.xcodeproj` in Xcode (generated via `cd ios && xcodegen generate`), select your Apple Developer team on both `BrowserdKey` and `BrowserdShareExtension` targets, and deploy to your iPhone.
1. Run `browserd pair-url` (or on `homelab2`: `docker exec browserd browserd pair-url --url http://192.168.68.52:8420`) and scan the QR code in **Settings → Scan Pairing QR Code**.
2. Enable Chrome passwords in **iOS Settings → General → AutoFill & Passwords → Chrome**.
3. In Mobile Chrome on any login page, tap **Share → Share to browserd**, tap the Password field (Face ID AutoFill), and tap **Share to browserd**.

### Opt-In On-Demand Headed Chromium (`chromium` Engine + Sidecar Launcher)

For sites with strict anti-bot / JS fingerprinting gates (`glama.ai`, `mcpservers.org`, etc.), `browserd` supports an opt-in **`chromium`** engine backed by the `browserd-chromium-launcher` sidecar (`deploy/Dockerfile.chromium`):

- **Zero idle overhead:** The sidecar idles at ~5 MB RAM with no `Xvfb` or `chromium` running. `POST /sessions` spawns an isolated `Xvfb` display + headed `chromium` (`--disable-blink-features=AutomationControlled`, realistic desktop UA, `1440x900` viewport, clean temp `--user-data-dir`) and proxies CDP over a single internal port (`/cdp/{id}`).
- **Clean teardown:** `DELETE /sessions/{id}` and the sidecar's idle reaper kill both `chromium` and `Xvfb` process groups (`kill(-pgid)`) and delete the temp user-data-dir so RAM drops back near zero.
- **Fail-closed when unconfigured:** When `[chromium].launcher_url` / `BROWSERD_CHROMIUM_URL` is unset, `chromium` requests return `503 Service Unavailable` without affecting `http` or `lightpanda`.
- **Per-client RBAC:** `chromium` is opt-in under `allow_engines` (`["*"]`, `["auto", "chromium"]`, or `["chromium"]`; clients with `allow_engines = ["auto"]` cannot use `chromium`). **Note:** `"*"` — the `token-gen --engine` default — includes `chromium`, so existing `"*"` tokens can use it as soon as a launcher is configured; restrict them to `["auto"]` if that is not wanted.
- **Full profile & secret parity:** Reuses encrypted profile cookies (`Network.setCookie` / `Network.getAllCookies` + 1-click extension handoff), 3-guard origin-bound `fill_secret`, DOM password masking, and outbound `SecretScrubber`.

- **Authenticated sidecar:** `/sessions` and the `/cdp/{id}` WebSocket proxy require `Authorization: Bearer $LAUNCHER_TOKEN`. The launcher refuses to start on a non-loopback bind without a token (override: `LAUNCHER_ALLOW_UNAUTHENTICATED=true`, not recommended). Chromium only navigates `http(s)://` URLs; its own DevTools port binds to `127.0.0.1` inside the sidecar.
- **Self-healing slots:** if the sidecar idle-reaps or loses a Chromium instance while the browserd session is still open, browserd frees the slot (reconciled against `GET /sessions`). `snapshot` serves the last snapshot; the next `navigate`/`click`/`fill`/`fill_secret`/`submit`/`screenshot` respawns Chromium, re-seeds cookies from the session jar and reloads the last URL before acting. Navigating an `auto` session away from a chromium-routed domain releases its Chromium immediately.
- **Screenshots & coordinate clicks (CAPTCHAs):** `screenshot` returns a masked JPEG/PNG of the page (MCP: an `image` content block plus a text metadata block) that an agent can show the user, and `click_at(x, y)` clicks image-grid tiles or widgets at those coordinates. Both are Chromium-only.
- **Live secret guards:** `fill_secret` re-checks the live `location.origin`, element type and form-action origin inside the same `Runtime.evaluate` that sets the value, so a JS redirect or re-render after the snapshot cannot steer a secret elsewhere (shared with Lightpanda).

- **Cancellation-safe lifecycle:** spawns run in a detached task with RAII guards, so a cancelled/timed-out `POST /sessions` still releases its slot/display, SIGKILLs the whole Chromium + Xvfb process groups and deletes the temp dir; a spawn whose requester went away is reaped as *unclaimed* after `LAUNCHER_UNCLAIMED_TIMEOUT_SECS` (60). browserd waits `2 × startup_timeout_ms + 15 s` for a spawn — well above the launcher's worst case. Stale `browserd-chromium-*` dirs are swept at launcher startup.
- **Per-origin headers & hooks:** `[defaults]` headers apply to all requests; `[domains."..."]` headers are added only to requests for that host (CDP `Fetch` interception, scoped to those hosts), never to third-party subresources. Lightpanda scopes them the same way; this needs a Lightpanda build whose CDP `Fetch` domain supports `enable` patterns and `continueRequest.headers` (current upstream does). With an older build, per-domain headers are simply not sent: if `Fetch.enable` is rejected nothing is intercepted, and if a header override is rejected the request is continued without it (or failed as a last resort), never left paused. **Note:** they are attached to *every* request to that host — including cross-site fetches made by other pages — so treat them like an ambient credential (cookie-equivalent), not a page-scoped secret. UA override, init scripts and resource blocking are reset when moving between hosts. A handoff UA is applied with matching `navigator.platform` and client hints (`Sec-CH-UA*`).

#### Chromium sandbox

Chromium runs **with its renderer sandbox**, as the non-root `browserd` user (uid 10001), in a container with **no capabilities** (`cap_drop: [ALL]`, `no-new-privileges`). Each renderer sits in its own user, PID and network namespaces, chrooted, under Chromium's seccomp-bpf filter, so a renderer exploit from a hostile page must also escape the sandbox before it can touch the sidecar (other sessions' cookie stores, DevTools ports).

- **How:** Chromium's sandbox needs unprivileged user namespaces. Docker's default seccomp profile blocks them for containers without `CAP_SYS_ADMIN`, so the sidecar runs with [`deploy/seccomp-chromium.json`](deploy/seccomp-chromium.json): Docker's default profile plus `clone`/`unshare` of user, PID and network namespaces only (mount/UTS/IPC/cgroup/time namespaces, `setns`, `mount` etc. stay blocked) and `chroot`. It is generated by [`deploy/seccomp-chromium.sh`](deploy/seccomp-chromium.sh) from the upstream profile pinned by commit and sha256; CI checks it is up to date and that the other namespace types fail inside the sidecar.
- **Why this option:** it is the least privilege that works. `--cap-add SYS_ADMIN` (or `privileged`) would hand the whole container mount/namespace admin rights. The setuid `chrome-sandbox` helper is not shipped by Debian's `chromium`, would need a root-owned setuid binary in the image (incompatible with `no-new-privileges`), and still needs namespace flags the default profile blocks. The trade-off of the chosen option: processes in the sidecar can create user namespaces, which exposes more kernel code to a process that is already compromised; Chromium's own seccomp filter still stops renderers from doing so.
- **Fail-closed:** at startup the launcher probes what the sandbox needs (clone into new user/PID/net namespaces, then chroot inside them). If that fails, or the launcher runs as root, it refuses to start and says why. `LAUNCHER_ALLOW_NO_SANDBOX=true` instead falls back to `--no-sandbox` with a warning (**not recommended**); `GET /health` reports `"sandbox": true|false`. If Chromium itself aborts (e.g. `No usable sandbox!`), its last stderr lines are returned in the `POST /sessions` error. The old `LAUNCHER_NO_SANDBOX` is ignored.
- **Host: no host change needed** on Ubuntu with Docker. Requirements: user namespaces enabled (`user.max_user_namespaces` > 0 and, on Ubuntu/Debian kernels, `kernel.unprivileged_userns_clone = 1`; both are the defaults). Verified on the homelab host (Ubuntu 22.04, kernel 5.15, arm64, Docker 29), which has no AppArmor userns restriction, and in CI on amd64 and arm64 GitHub runners, which do have it. On Ubuntu 23.10+ `kernel.apparmor_restrict_unprivileged_userns = 1` (the default) only restricts *unconfined* processes; containers run under Docker's `docker-default` AppArmor profile, which does not restrict user namespaces, so **leave the sysctl at 1** (turning it off weakens the whole host) and add no AppArmor profile. Do **not** run the sidecar with `apparmor=unconfined`: on such hosts it then falls under the restriction, and the launcher refuses to start ("a user namespace was created but has no privileges inside it").
- **Residual risk:** all sessions still share one UID inside the sidecar, so a full sandbox escape reaches concurrent sessions. The sidecar holds no browserd secrets (vault/admin tokens never enter it), its state lives on `tmpfs` and is deleted per session, and Chromium is kept up to date by rebuilding the image. For sensitive profiles set `max_sessions = 1`.

Enable the sidecar with Docker Compose (the same env file feeds browserd's `env_file` and the sidecar's `${BROWSERD_CHROMIUM_TOKEN}` interpolation):

```bash
echo "BROWSERD_CHROMIUM_TOKEN=$(openssl rand -hex 32)" >> .env
docker compose -f deploy/docker-compose.yml --env-file .env --profile chromium up -d
```

And configure `browserd` via `config.toml` or env vars:

```bash
BROWSERD_CHROMIUM_URL=http://browserd-chromium:9223
BROWSERD_CHROMIUM_TOKEN=<same-secret-as-LAUNCHER_TOKEN>
BROWSERD_CHROMIUM_MAX_SESSIONS=2
BROWSERD_CHROMIUM_IDLE_TIMEOUT_SECS=300
```

#### Infra checklist (`blossomstack/ops` `stacks/browserd/docker-compose.yml`)

1. Add a `browserd-chromium` service built from this repo's `deploy/Dockerfile.chromium` (same git ref as `browserd`), on the existing internal bridge network only — **no `ports:`** (use `expose: ["9223"]`).
2. Set `init: true`, `shm_size: "1g"`, `mem_limit: "1536m"` (≈600 MB per active session at `max_sessions=2`), `pids_limit: 1024`, `restart: unless-stopped`, and `tmpfs: ["/tmp:mode=1777,size=256m"]` so Chromium's cookie DBs never touch the container's writable layer.
3. Sandbox (see [Chromium sandbox](#chromium-sandbox)): copy `deploy/seccomp-chromium.json` from the same git ref next to the compose file and set `security_opt: ["seccomp=./seccomp-chromium.json", "no-new-privileges:true"]` and `cap_drop: [ALL]`. Recent Docker Compose resolves the path relative to the compose file; use an absolute path with older versions. No `cap_add`, no `privileged`, no host sysctl or AppArmor change; do not set `apparmor=unconfined`. Do not run the service as root (keep the image's `USER`). **Ship the profile, `security_opt` and `cap_drop` in the same deploy as the image bump**: the new image refuses to start without them (the Chromium engine would return `503` while the sidecar crash-loops). Drop the obsolete `LAUNCHER_NO_SANDBOX` from the env (it is ignored with a warning). Re-copy the JSON whenever the image ref changes. After deploy: `docker exec browserd-chromium curl -s localhost:9223/health` must show `"sandbox":true` (the launcher exits otherwise).
4. Sidecar env: `LAUNCHER_TOKEN` (random 32+ bytes), optional `LAUNCHER_MAX_SESSIONS` / `LAUNCHER_IDLE_TIMEOUT_SECS` (defaults `2` / `300`), `LAUNCHER_STARTUP_TIMEOUT_MS` equal to browserd's `[chromium].startup_timeout_ms` (default `15000`). Do **not** pass browserd's vault/admin secrets to this container. If the token comes from an env file, make sure compose *interpolation* reads it (`--env-file`), not just browserd's `env_file:`.
5. `browserd` env: `BROWSERD_CHROMIUM_URL=http://browserd-chromium:9223` and `BROWSERD_CHROMIUM_TOKEN=<same token>`; keep `BROWSERD_CHROMIUM_MAX_SESSIONS` ≤ the sidecar's cap.
6. Grant access per client via `allow_engines` (add `"chromium"`), and/or route domains with `[domains."glama.ai"] engine = "chromium"`.
7. The main `browserd` image is unchanged (no Chromium inside); without `BROWSERD_CHROMIUM_URL`, `chromium` requests return `503` and other engines are unaffected.

### Docker Compose Deployment (`deploy/`)

`deploy/docker-compose.yml` runs `browserd` (bound strictly to LAN port `8420`) alongside `lightpanda/browser:latest` on an internal Docker bridge network (`ws://lightpanda:9222`, never exposed to LAN), with an encrypted persistent `/data` volume.

### MCP Tools (`POST /mcp` or `--mcp-stdio`)

`session_create`, `session_close`, `navigate`, `snapshot`, `click`, `fill`, `fill_secret`, `submit`, `screenshot`, `click_at`, `secret_list`, `request_cookie_handoff`, `handoff_status`.

- `screenshot` (`session_id`, optional `format`, `quality`, `full_page`; Chromium only) returns `content: [{ "type": "image", "data": "<base64>", "mimeType": "image/jpeg" }, { "type": "text", "text": "<metadata JSON>" }]`. The metadata (`mime_type`, `byte_len`, `url`, `viewport`, `full_page`, `image_scale`, `masked_fields`) is also in `structuredContent`, without the image data. Secret fields are masked before capture, as for REST.
- `click_at` (`session_id`, `x`, `y`; Chromium only) clicks at viewport CSS pixel coordinates from the latest screenshot.

## Testing

```bash
cargo test
```
