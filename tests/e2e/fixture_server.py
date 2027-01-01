"""Fixture web server for tests/e2e/chromium_guards.sh.

Serves pages/ plus:
  GET  /redirect?to=URL  -> 302 to URL
  GET  /echo-headers     -> page listing the request headers
  POST any               -> "POSTED" page (the body is read but never logged)
Reachable as both http://fixture:8000 and http://fixture2:8000 (two origins).
"""
import html
import http.server
import sys
import urllib.parse
from functools import partial


class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stdout.write("%s %s\n" % (self.headers.get("Host"), fmt % args))
        sys.stdout.flush()

    def _html(self, body):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        if url.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", urllib.parse.parse_qs(url.query)["to"][0])
            self.end_headers()
        elif url.path == "/echo-headers":
            self._html(
                "<html><body><h1>ECHO-PAGE</h1><pre>%s</pre></body></html>"
                % html.escape(str(self.headers))
            )
        else:
            super().do_GET()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._html("<html><body><h1>POSTED</h1></body></html>")


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(
        ("0.0.0.0", 8000), partial(Handler, directory=sys.argv[1])
    )
    server.serve_forever()
