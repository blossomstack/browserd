# browserd Cookie Handoff — Chrome Extension (MV3)

Zero-dependency, unpacked Manifest V3 Chromium extension (Chrome, Brave, Arc, Edge) for **1-click cookie & User-Agent handoff** to `browserd` — including `HttpOnly`, `Secure`, `SameSite`, and `cf_clearance` cookies without DevTools copy-paste or Chrome Web Store review.

## Install (3 Steps)

1. **Get the extension folder:**
   - Either click **Download 1-Click Chrome Extension (.zip)** in your `browserd` web console (`/ui#handoff`) and unzip `browserd-extension.zip`, **or** use the `extension/` directory directly from this repo.
2. **Load unpacked in Chrome:**
   - Open `chrome://extensions`
   - Toggle **Developer mode** (top-right)
   - Click **Load unpacked** and select the `browserd-extension` (or `extension/`) folder.
3. **One-time setup:**
   - Click the extension's **Details → Extension options** (or click the toolbar icon → **Open Settings**).
   - Enter your `browserd` base URL (e.g. `https://browserd.lan.tthh.ca` or `http://192.168.68.60:8420`) and `BROWSERD_ADMIN_TOKEN`.
   - Click **Save**, then **Test Connection** to verify.

## Daily 1-Click Usage

1. Sign in or complete a CAPTCHA / Cloudflare Turnstile in your normal browser tab.
2. Click the **browserd Cookie Handoff** toolbar icon.
   - Any pending agent handoff matching the current tab's origin is **auto-selected** as the default 1-click target.
   - Or choose **Ad-hoc profile push** to pick an existing profile (or enter a new profile name) and persist cookies into `<data_dir>/profiles/<name>.enc`.
3. Click **Send to browserd** — all cookies for the active tab (including `HttpOnly`) plus your browser's `User-Agent` are sent directly to `POST /admin/cookies`.

## Security & Privacy

- **Zero-leak UI:** Cookie values and your admin token are never displayed in the UI or logged to the console.
- **Local-only credentials:** `BROWSERD_ADMIN_TOKEN` is stored in `chrome.storage.local` (never synced to Chrome Sync) and sent only to your configured `browserd` URL via `Authorization: Bearer ...`.
- **Direct LAN/TLS transport:** Uses `host_permissions` (`http://*/*`, `https://*/*`) strictly to read active-tab cookies (`chrome.cookies.getAll`) and POST directly to your `browserd` instance without third-party servers.
