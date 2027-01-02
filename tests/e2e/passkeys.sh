#!/usr/bin/env bash
# End-to-end WebAuthn / CTAP2 passkey test against real sandboxed Chromium:
#   1. Register a passkey via navigator.credentials.create() on http://app.localhost:8000
#   2. Confirm it persisted in the encrypted vault via GET /admin/passkeys (metadata only)
#   3. Close session 1, open a brand-new Chromium session 2
#   4. Headlessly authenticate via navigator.credentials.get() on http://app.localhost:8000
#   5. Confirm signCount incremented and persisted back to /data/secrets.vault.json
#   6. Confirm wrong-origin / wrong-rpId rejection on http://other.localhost:8000
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
A=http://app.localhost:8000
B=http://other.localhost:8000
NET=bwd-pk-e2e
CONTAINERS=(bwd-pk bwd-pk-chromium fixture-pk)
body=$(mktemp)
cfg=$(mktemp)
vault_dir=$(mktemp -d)
chmod 644 "$cfg"
chmod 777 "$vault_dir"

cleanup() {
  local rc=$?
  if [ "$rc" != 0 ]; then
    for c in "${CONTAINERS[@]}"; do
      docker inspect "$c" >/dev/null 2>&1 || continue
      echo "--- logs: $c"
      docker logs "$c" 2>&1 | tail -100
    done
  fi
  docker rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -f "$body" "$cfg"
  rm -rf "$vault_dir" 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT
docker rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true

docker network create "$NET" >/dev/null

cat > "$cfg" <<TOML
[server]
bind = "0.0.0.0:8420"
data_dir = "/data"
TOML

docker run -d --name bwd-pk-chromium --network "$NET" --init --shm-size=1g \
  --tmpfs /tmp:mode=1777,size=256m -e LAUNCHER_TOKEN=e2e \
  --security-opt "seccomp=$here/../../deploy/seccomp-chromium.json" \
  --security-opt no-new-privileges --cap-drop ALL browserd-chromium:ci >/dev/null

# Share Chromium's network namespace so *.localhost (which Chromium always resolves
# to 127.0.0.1, ignoring DNS) reaches the fixture server as real W3C Secure Contexts.
docker run -d --name fixture-pk --network container:bwd-pk-chromium \
  -v "$here:/srv:ro" python:3-alpine python -u /srv/fixture_server.py /srv/pages >/dev/null

docker run -d --name bwd-pk --network "$NET" -p 8421:8420 \
  -e BROWSERD_ADMIN_TOKEN=e2e -e BROWSERD_VAULT_PASSPHRASE=e2e \
  -e BROWSERD_CHROMIUM_URL=http://bwd-pk-chromium:9223 -e BROWSERD_CHROMIUM_TOKEN=e2e \
  -v "$cfg:/etc/browserd/config.toml:ro" \
  -v "$vault_dir:/data" \
  browserd:ci >/dev/null

for _ in $(seq 1 30); do curl -sf http://localhost:8421/health >/dev/null && break; sleep 1; done

req() {
  curl -s -o "$body" -w '%{http_code}' -X "$1" "http://localhost:8421$2" \
    -H "Authorization: Bearer e2e" -H 'Content-Type: application/json' ${3:+-d "$3"}
}
expect() {
  local want=$1 got
  shift
  got=$(req "$@")
  if [ "$got" != "$want" ]; then
    echo "FAIL: $1 $2 -> $got (want $want)"
    cat "$body"; echo; exit 1
  fi
  echo "ok: $1 $2 -> $got"
}
btn_ref() { jq -r --arg t "$1" '[.elements[] | select(.label == $t or .text == $t)][0].ref_id' "$body"; }
wait_status() {
  local sid=$1 want=$2
  for _ in $(seq 1 25); do
    expect 200 GET "/sessions/$sid/snapshot" >/dev/null
    if jq -r '.text' "$body" | grep -q "$want"; then
      return 0
    fi
    sleep 0.3
  done
  echo "FAIL: timed out waiting for status '$want'; snapshot text:"
  jq -r '.text' "$body"
  exit 1
}

echo "== [passkeys] Session 1: register passkey on $A (profile=passkey-e2e)"
expect 201 POST /sessions '{"engine":"chromium","profile":"passkey-e2e"}'
sid1=$(jq -r .session_id "$body")
expect 200 POST "/sessions/$sid1/navigate" "{\"url\":\"$A/passkey.html\"}"
reg_ref=$(btn_ref Register)
expect 200 POST "/sessions/$sid1/click" "{\"ref\":\"$reg_ref\"}"
wait_status "$sid1" "register:ok"
expect 200 DELETE "/sessions/$sid1"

echo "== [passkeys] Verify encrypted vault persisted passkey metadata (profile-scoped, no private key!)"
test -f "$vault_dir/secrets.vault.json" || { echo "FAIL: secrets.vault.json missing"; exit 1; }
expect 200 GET /admin/passkeys
cat "$body"
jq -e '.passkeys | length == 1' "$body" >/dev/null
jq -e '.passkeys[0].rp_id == "app.localhost"' "$body" >/dev/null
jq -e '.passkeys[0].profile == "passkey-e2e"' "$body" >/dev/null
jq -e '(.passkeys[0] | has("private_key_pkcs8") or has("private_key") or has("credential_id")) | not' "$body" >/dev/null

echo "== [passkeys] Session 2: headless authentication on $A (profile=passkey-e2e)"
expect 201 POST /sessions '{"engine":"chromium","profile":"passkey-e2e"}'
sid2=$(jq -r .session_id "$body")
expect 200 POST "/sessions/$sid2/navigate" "{\"url\":\"$A/passkey.html\"}"
login_ref=$(btn_ref Login)
expect 200 POST "/sessions/$sid2/click" "{\"ref\":\"$login_ref\"}"
wait_status "$sid2" "login:ok"

echo "== [passkeys] Verify signCount incremented & persisted"
expect 200 GET /admin/passkeys
cat "$body"
sc=$(jq -r '.passkeys[0].sign_count' "$body")
echo "persisted sign_count=$sc"
test "$sc" -ge 1 || { echo "FAIL: expected sign_count >= 1, got $sc"; exit 1; }
jq -e '.passkeys[0].last_used_at != null' "$body" >/dev/null

echo "== [passkeys] Verify wrong-origin / wrong-rpId rejection on $B"
expect 200 POST "/sessions/$sid2/navigate" "{\"url\":\"$B/passkey.html\"}"
wrong_ref=$(btn_ref LoginWrongRp)
expect 200 POST "/sessions/$sid2/click" "{\"ref\":\"$wrong_ref\"}"
wait_status "$sid2" "wrongrp:rejected"

expect 200 DELETE "/sessions/$sid2"

echo "== [passkeys] Verify ephemeral session does not receive passkey-e2e passkey or persist new ones"
expect 201 POST /sessions '{"engine":"chromium"}'
sid_eph=$(jq -r .session_id "$body")
expect 200 POST "/sessions/$sid_eph/navigate" "{\"url\":\"$A/passkey.html\"}"
reg_ref=$(btn_ref Register)
expect 200 POST "/sessions/$sid_eph/click" "{\"ref\":\"$reg_ref\"}"
wait_status "$sid_eph" "register:ok"
expect 200 DELETE "/sessions/$sid_eph"
expect 200 GET /admin/passkeys
jq -e '.passkeys | length == 1' "$body" >/dev/null
jq -e '.passkeys[0].profile == "passkey-e2e"' "$body" >/dev/null

echo "PASS: real Chromium WebAuthn/CTAP2 passkeys e2e succeeded"
