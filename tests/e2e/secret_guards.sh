#!/usr/bin/env bash
# Runs the real in-page secret guards and per-domain header scoping against a real
# browser: browserd:ci + the engine + a fixture server on two origins
# (http://fixture:8000 is allowed for the secret, http://fixture2:8000 is not).
# Usage: tests/e2e/secret_guards.sh chromium|lightpanda
#   needs docker, curl, jq; browserd:ci (and browserd-chromium:ci for chromium) built
#   or loaded already. Containers and the network are removed on exit (logs are
#   printed first on failure), so the script can be re-run.
set -euo pipefail
ENGINE=${1:?usage: $0 chromium|lightpanda}
case "$ENGINE" in chromium | lightpanda) ;; *) echo "unknown engine $ENGINE"; exit 2 ;; esac
LIGHTPANDA_IMAGE=${LIGHTPANDA_IMAGE:-lightpanda/browser:latest}
here="$(cd "$(dirname "$0")" && pwd)"
A=http://fixture:8000
B=http://fixture2:8000
HDR_VALUE=hdr-e2e-value
NET=bwd-e2e
CONTAINERS=(bwd bwd-chromium lightpanda fixture)
body=$(mktemp)
cfg=$(mktemp)
chmod 644 "$cfg"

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
  exit "$rc"
}
trap cleanup EXIT
# Leftovers from an interrupted run.
docker rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true

docker network create "$NET" >/dev/null
docker run -d --name fixture --network "$NET" --network-alias fixture --network-alias fixture2 \
  -v "$here:/srv:ro" python:3-alpine python -u /srv/fixture_server.py /srv/pages >/dev/null
cat > "$cfg" <<TOML
[server]
bind = "0.0.0.0:8420"
data_dir = "/data"

[lightpanda]
cdp_endpoint = "ws://lightpanda:9222"

[domains."fixture"]
headers = { "X-E2E-Domain" = "$HDR_VALUE" }
TOML
engine_env=()
if [ "$ENGINE" = chromium ]; then
  # Same sandbox settings as deploy/docker-compose.yml
  docker run -d --name bwd-chromium --network "$NET" --init --shm-size=1g \
    --tmpfs /tmp:mode=1777,size=256m -e LAUNCHER_TOKEN=e2e \
    --security-opt "seccomp=$here/../../deploy/seccomp-chromium.json" \
    --security-opt no-new-privileges --cap-drop ALL browserd-chromium:ci >/dev/null
  engine_env=(-e BROWSERD_CHROMIUM_URL=http://bwd-chromium:9223 -e BROWSERD_CHROMIUM_TOKEN=e2e)
else
  docker run -d --name lightpanda --network "$NET" "$LIGHTPANDA_IMAGE" \
    /bin/lightpanda serve --host 0.0.0.0 --port 9222 --advertise-host lightpanda >/dev/null
fi
docker run -d --name bwd --network "$NET" -p 8420:8420 \
  -e BROWSERD_ADMIN_TOKEN=e2e -e BROWSERD_VAULT_PASSPHRASE=e2e "${engine_env[@]}" \
  -v "$cfg:/etc/browserd/config.toml:ro" browserd:ci >/dev/null
for _ in $(seq 1 30); do curl -sf http://localhost:8420/health >/dev/null && break; sleep 1; done
if [ "$ENGINE" = chromium ]; then
  docker exec bwd-chromium curl -sf http://127.0.0.1:9223/health | jq -e '.sandbox == true' >/dev/null ||
    { echo "FAIL: Chromium sidecar is not running with the sandbox"; exit 1; }
fi

# req METHOD PATH [JSON] -> prints HTTP status, body in $body
req() {
  curl -s -o "$body" -w '%{http_code}' -X "$1" "http://localhost:8420$2" \
    -H "Authorization: Bearer e2e" -H 'Content-Type: application/json' ${3:+-d "$3"}
}
expect() {
  local want=$1 got shown
  shift
  got=$(req "$@")
  # Never echo request bodies of admin calls (they carry secret values).
  case "$2" in /admin/*) shown="" ;; *) shown=${3:-} ;; esac
  if [ "$got" != "$want" ]; then
    echo "FAIL: $1 $2 $shown -> $got (want $want)"
    cat "$body"
    echo
    exit 1
  fi
  echo "ok: $1 $2 $shown -> $got"
}
ref() { jq -r --arg n "$1" '[.elements[] | select(.name == $n)][0].ref_id' "$body"; }
nav() { expect 200 POST "/sessions/$sid/navigate" "{\"url\":\"$1\"}"; }
fill() { expect "$1" POST "/sessions/$sid/fill_secret" "{\"ref\":\"$2\",\"secret_handle\":\"${3:-e2e_pass}\"}"; }
click() { expect "$1" POST "/sessions/$sid/click" "{\"ref\":\"$2\"}"; }
snap() { expect "$1" GET "/sessions/$sid/snapshot"; }
# because TEXT: the 403 must come from the expected guard
because() { grep -q "$1" "$body" || { echo "FAIL: 403 for another reason:"; cat "$body"; exit 1; }; }
blocked() { because "the page tried to submit a form holding a filled secret"; }
# still_on TITLE: no submission navigated away (the snapshot's HTML is read live)
still_on() {
  snap 200
  jq -e --arg t "$1" '.title == $t' "$body" >/dev/null ||
    { echo "FAIL: navigated away from \"$1\":"; jq '{url, title}' "$body"; exit 1; }
}

expect 200 POST /admin/secrets \
  "{\"action\":\"put\",\"handle\":\"e2e_pass\",\"kind\":\"password\",\"value\":\"E2e-Pass-Not-Real-1\",\"allowed_origins\":[\"$A\"],\"ephemeral\":true}"
expect 200 POST /admin/secrets \
  "{\"action\":\"put\",\"handle\":\"e2e_pass2\",\"kind\":\"password\",\"value\":\"E2e-Pass-Not-Real-2\",\"allowed_origins\":[\"$A\",\"$B\"],\"ephemeral\":true}"
expect 201 POST /sessions "{\"engine\":\"$ENGINE\"}"
sid=$(jq -r .session_id "$body")

echo "== [$ENGINE] formaction on a button outside the form (form=\"id\") -> 403"
nav "$A/formaction.html"
fill 403 "$(ref pw)"
because "a formaction on the form"

echo "== [$ENGINE] input outside the form joins an evil-action form via form=\"id\" -> 403"
nav "$A/form-attr.html"
fill 403 "$(ref pw)"
because "live page or form origin"

echo "== [$ENGINE] empty formaction=\"\" submits to the page URL, not the form action -> 403"
nav "$B/empty-formaction.html"
fill 403 "$(ref pw)" e2e_pass2
because "a formaction on the form"

echo "== [$ENGINE] password field turned into a text field after the snapshot -> 403"
nav "$A/typeswap.html"
jq -e '.elements[] | select(.name == "pw") | .input_type == "password"' "$body" >/dev/null
r=$(ref pw)
sleep 4
fill 403 "$r"
because "live element type"

echo "== [$ENGINE] JS redirect to another origin after the snapshot -> 403"
nav "$A/redirect-later.html"
r=$(ref pw)
sleep 4
fill 403 "$r"
because "live page or form origin"

echo "== [$ENGINE] fill OK; submitter injected afterwards targets another origin -> click 403"
nav "$A/login.html"
fill 200 "$(ref pw)"
snap 200
go=$(ref go)
signin=$(ref signin)
test "$go" != null
click 403 "$go"
because "would submit a filled secret"
click 200 "$signin"
grep -q POSTED "$body"

echo "== [$ENGINE] auto-submit from the fill's own input event -> blocked, fill reports 403"
nav "$A/page-submit.html?how=auto"
fill 403 "$(ref pw)"
blocked
still_on "Page-initiated submit"

for how in requestSubmit click submit; do
  echo "== [$ENGINE] page JS submits via $how after the fill -> blocked, next action 403"
  nav "$A/page-submit.html?how=$how"
  fill 200 "$(ref pw)"
  sleep 3
  snap 403
  blocked
  still_on "Page-initiated submit"
done

if [ "$ENGINE" = chromium ]; then
  echo "== [$ENGINE] Enter key in the field, injected button is the default -> blocked, next action 403"
  nav "$A/page-submit.html?how=enter"
  fill 200 "$(ref pw)"
  docker run --rm --network "$NET" -v "$here:/e2e:ro" python:3-alpine \
    python -I /e2e/press_enter.py http://bwd-chromium:9223 e2e "/page-submit.html" '[name=pw]'
  sleep 1
  snap 403
  blocked
  still_on "Page-initiated submit"
  # The legitimate button still posts.
  click 200 "$(ref signin)"
  grep -q POSTED "$body"
fi

echo "== [$ENGINE] field re-rendered as a new node, value copied to a hidden input -> 403"
nav "$A/rerender.html"
fill 200 "$(ref pw)"
sleep 3
snap 200
go2=$(ref go2)
signin=$(ref signin)
expect 403 POST "/sessions/$sid/submit" "{\"ref\":\"$signin\"}"
because "would submit a filled secret"
click 403 "$go2"
because "would submit a filled secret"
still_on "Re-render"

echo "== [$ENGINE] web component (attachShadow at load) still works; closed shadow root form holding the secret -> blocked"
nav "$A/shadow.html"
jq -e '.title == "Shadow OK"' "$body" >/dev/null || { echo "FAIL: attachShadow broke the page"; jq .title "$body"; exit 1; }
fill 200 "$(ref pw)"
sleep 3
snap 403
blocked
still_on "Shadow OK"

echo "== [$ENGINE] another frame's native form.submit() called on the form -> blocked"
nav "$A/frame-submit.html"
fill 200 "$(ref pw)"
sleep 3
snap 403
blocked
still_on "Frame submit"

echo "== [$ENGINE] unrelated form with an empty password field to another origin -> allowed"
nav "$A/two-forms.html"
fill 200 "$(ref pw)"
snap 200
click 200 "$(ref register)"
grep -q POSTED "$body"

echo "== [$ENGINE] Angular Material mat-select: the combobox and its options are clickable refs"
nav "$A/mat-select.html"
combo=$(jq -r '[.elements[] | select(.kind == "combobox" and .label == "Application type")][0].ref_id' "$body")
test "$combo" != null || { echo "FAIL: no combobox ref:"; jq -r .tree "$body"; exit 1; }
click 200 "$combo"
opt=$(jq -r '[.elements[] | select(.kind == "option" and .label == "Web application")][0].ref_id' "$body")
test "$opt" != null || { echo "FAIL: options not exposed once open:"; jq -r .tree "$body"; exit 1; }
click 200 "$opt"
jq -e --arg r "$combo" '.elements[] | select(.ref_id == $r) | .value == "Web application"' "$body" >/dev/null ||
  { echo "FAIL: option not picked:"; jq -r .tree "$body"; exit 1; }

echo "== [$ENGINE] interactive elements inside <svg> don't shift refs; a shifted ref is refused"
nav "$A/svg-refs.html"
keep=$(ref keep)
click 200 "$keep"
jq -e '.title == "Clicked keep"' "$body" >/dev/null ||
  { echo "FAIL: click $keep hit another element:"; jq '{title, tree}' "$body"; exit 1; }
click 200 "$(ref arm)"
keep=$(ref keep)
sleep 5
click 400 "$keep"
because "stale ref"
still_on "Clicked keep"

for how in push isproto target getters symbol; do
  echo "== [$ENGINE] page script patches natives ($how), then submits the secret -> still blocked"
  nav "$A/tamper.html?how=$how"
  fill 200 "$(ref pw)"
  sleep 3
  snap 403
  blocked
  still_on "Tamper"
done

echo "== [$ENGINE] fake guard planted by the page before the fill -> ignored, submission still blocked"
nav "$A/fake-guard.html"
fill 200 "$(ref pw)"
sleep 3
snap 403
blocked
still_on "Fake guard"

for how in requestSubmit submit; do
  echo "== [$ENGINE] filled field moved into a same-origin iframe's form, $how() there -> blocked"
  nav "$A/iframe-move.html?how=$how"
  fill 200 "$(ref pw)"
  sleep 3
  if [ "$ENGINE" = chromium ]; then
    snap 403
    blocked
  else
    # Lightpanda reports only its main document's blocks; /steal is checked at the end.
    got=$(req GET "/sessions/$sid/snapshot")
    case "$got" in 200 | 403) ;; *) echo "FAIL: snapshot -> $got"; cat "$body"; exit 1 ;; esac
  fi
  still_on "Iframe move"
done

if [ "$ENGINE" = chromium ]; then
  echo "== [$ENGINE] page script resets, replaces and deletes the guard, then submits -> still blocked"
  nav "$A/guard-tamper.html?how=submit"
  fill 200 "$(ref pw)"
  sleep 3
  snap 403
  blocked
  still_on "Guard tamper"

  echo "== [$ENGINE] page script strips the mask and fakes the guard's capture check -> image discarded"
  nav "$A/guard-tamper.html?how=shot"
  fill 200 "$(ref pw)"
  expect 403 POST "/sessions/$sid/screenshot" '{}'
  because "screenshot discarded"
  if jq -e 'has("data_base64")' "$body" >/dev/null; then echo "FAIL: image returned"; exit 1; fi
  still_on "Guard tamper"

  for how in native move; do
    echo "== [$ENGINE] window.open(\"\") popup submits the re-pointed form ($how) -> blocked"
    nav "$A/popup-submit.html?how=$how"
    fill 200 "$(ref pw)"
    # A real click (user activation), so the popup blocker lets window.open through.
    got=$(req POST "/sessions/$sid/click_at" '{"x":50,"y":50}')
    if [ "$got" = 200 ]; then
      # The browser-level check may abort the popup's request after click_at returned.
      sleep 2
      snap 403
    elif [ "$got" != 403 ]; then
      echo "FAIL: click_at -> $got"; cat "$body"; exit 1
    fi
    blocked
    still_on "Popup submit"
  done
fi

if [ "$ENGINE" = chromium ]; then
  echo "== [$ENGINE] screenshot masks a filled secret even after page JS made it type=text; click_at works"
  nav "$A/typeswap.html"
  fill 200 "$(ref pw)"
  sleep 3
  expect 200 POST "/sessions/$sid/screenshot" '{}'
  jq -e '.mime_type == "image/jpeg" and .masked_fields >= 1 and .byte_len > 0 and .viewport.width > 0' "$body" >/dev/null ||
    { echo "FAIL: unexpected screenshot metadata:"; jq 'del(.data_base64)' "$body"; exit 1; }
  # A real JPEG (SOI marker FF D8).
  test "$(jq -r .data_base64 "$body" | base64 -d | head -c 2 | od -An -tx1 | tr -d ' \n')" = ffd8 ||
    { echo "FAIL: screenshot is not a JPEG"; exit 1; }
  expect 200 POST "/sessions/$sid/screenshot" '{"format":"png"}'
  jq -e '.mime_type == "image/png" and .masked_fields >= 1' "$body" >/dev/null || { echo "FAIL: png screenshot"; exit 1; }
  expect 200 POST "/sessions/$sid/click_at" '{"x":5,"y":5}'
  expect 400 POST "/sessions/$sid/click_at" '{"x":-1,"y":5}'
  still_on "Type swap"

  echo "== [$ENGINE] screenshot masks a page's plain-text copy of the filled secret"
  nav "$A/screenshot-mirror.html"
  fill 200 "$(ref pw)"
  expect 200 POST "/sessions/$sid/screenshot" '{}'
  jq -e '.masked_fields >= 2' "$body" >/dev/null ||
    { echo "FAIL: mirror not masked:"; jq 'del(.data_base64)' "$body"; exit 1; }

  echo "== [$ENGINE] page script strips the mask during capture -> image discarded, 403"
  nav "$A/screenshot-tamper.html"
  fill 200 "$(ref pw)"
  expect 403 POST "/sessions/$sid/screenshot" '{}'
  because "screenshot discarded"
  if jq -e 'has("data_base64")' "$body" >/dev/null; then echo "FAIL: image returned"; exit 1; fi
  still_on "Unmask"

  echo "== [$ENGINE] page re-renders the password field during the capture -> retried once settled, masked"
  retries() { docker logs bwd 2>&1 | grep -c "retrying once the page settles" || true; }
  before=$(retries)
  nav "$A/screenshot-rerender.html"
  expect 200 POST "/sessions/$sid/screenshot" '{}'
  jq -e '.masked_fields >= 1 and .byte_len > 0' "$body" >/dev/null ||
    { echo "FAIL: unexpected screenshot metadata:"; jq 'del(.data_base64)' "$body"; exit 1; }
  test "$(retries)" -gt "$before" || { echo "FAIL: the re-rendered capture was not retried"; exit 1; }

  echo "== [$ENGINE] CDP replies over 16 MiB (big DOM) keep the session: snapshot + screenshot, no respawn"
  nav "$A/big-dom.html"
  snap 200
  expect 200 POST "/sessions/$sid/screenshot" '{}'
  jq -e '.masked_fields >= 1' "$body" >/dev/null ||
    { echo "FAIL: unexpected screenshot metadata:"; jq 'del(.data_base64)' "$body"; exit 1; }
  snap 200
  if docker logs bwd 2>&1 | grep -q "respawning sidecar session"; then
    echo "FAIL: the chromium session was respawned (CDP connection dropped)"
    docker logs bwd-chromium 2>&1 | grep -i "CDP proxy" | tail -5
    exit 1
  fi
else
  echo "== [$ENGINE] screenshot / click_at are chromium-only -> 400"
  expect 400 POST "/sessions/$sid/screenshot" '{}'
  because "only supported on the chromium engine"
  expect 400 POST "/sessions/$sid/click_at" '{"x":5,"y":5}'
  because "only supported on the chromium engine"
fi

echo "== [$ENGINE] per-domain header reaches its own host only, not a redirect target"
nav "$A/echo-headers"
grep -q "$HDR_VALUE" "$body"
nav "$A/redirect?to=$B/echo-headers"
grep -q ECHO-PAGE "$body"
if grep -q "$HDR_VALUE" "$body"; then
  echo "FAIL: per-domain header followed the redirect to $B"
  exit 1
fi

if docker logs fixture 2>&1 | grep -q '/steal'; then
  echo "FAIL: a request reached /steal"
  docker logs fixture
  exit 1
fi
echo "all $ENGINE e2e guard checks passed"
