"""Press a real Enter key in the focused field of the Chromium page browserd drives.

browserd has no key-press action, so the e2e test opens a second CDP connection via
the sidecar's authenticated /cdp/{id} proxy and sends trusted Input.dispatchKeyEvent
events, which trigger the browser's own implicit form submission.
Usage: press_enter.py LAUNCHER_URL TOKEN PAGE_URL_SUBSTRING CSS_SELECTOR
(stdlib only: runs in python:3-alpine)
"""
import base64
import json
import os
import socket
import struct
import sys
import urllib.parse
import urllib.request


class Ws:
    def __init__(self, url, token):
        u = urllib.parse.urlparse(url)
        self.sock = socket.create_connection((u.hostname, u.port or 80), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(
            (
                f"GET {u.path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\nAuthorization: Bearer {token}\r\n\r\n"
            ).encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            head += self.sock.recv(1)
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise SystemExit(f"websocket upgrade failed: {head!r}")
        self.next_id = 0

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise SystemExit("websocket closed")
            buf += chunk
        return buf

    def _recv_text(self):
        msg = b""
        while True:
            b0, b1 = self._recv_exact(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._recv_exact(8))[0]
            msg += self._recv_exact(n)
            if b0 & 0x80:
                if b0 & 0x0F in (1, 0):
                    return msg.decode()
                msg = b""  # control frame: ignore

    def call(self, method, params=None, session=None):
        self.next_id += 1
        req = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            req["sessionId"] = session
        data = json.dumps(req).encode()
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x81]) + (
            bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n)
        )
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        while True:
            resp = json.loads(self._recv_text())
            if resp.get("id") == self.next_id:
                if "error" in resp:
                    raise SystemExit(f"{method} failed: {resp['error']}")
                return resp["result"]


def main():
    launcher, token, page_substr, selector = sys.argv[1:5]
    req = urllib.request.Request(
        f"{launcher}/sessions", headers={"Authorization": f"Bearer {token}"}
    )
    ids = json.load(urllib.request.urlopen(req))["ids"]
    if len(ids) != 1:
        raise SystemExit(f"expected one chromium session, got {ids}")
    ws = Ws(launcher.replace("http://", "ws://") + f"/cdp/{ids[0]}", token)
    pages = [
        t
        for t in ws.call("Target.getTargets")["targetInfos"]
        if t["type"] == "page" and page_substr in t["url"]
    ]
    if len(pages) != 1:
        raise SystemExit(f"expected one page matching {page_substr!r}, got {pages}")
    sid = ws.call("Target.attachToTarget", {"targetId": pages[0]["targetId"], "flatten": True})[
        "sessionId"
    ]
    focused = ws.call(
        "Runtime.evaluate",
        {
            "expression": f"(() => {{ const e = document.querySelector({json.dumps(selector)});"
            " if (!e) return false; e.focus(); return document.activeElement === e; })()",
            "returnByValue": True,
        },
        sid,
    )
    if focused["result"].get("value") is not True:
        raise SystemExit(f"could not focus {selector}")
    key = {"key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13}
    ws.call("Input.dispatchKeyEvent", {"type": "keyDown", "text": "\r", **key}, sid)
    ws.call("Input.dispatchKeyEvent", {"type": "keyUp", **key}, sid)
    print("pressed Enter")


if __name__ == "__main__":
    main()
