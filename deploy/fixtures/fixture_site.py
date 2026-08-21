"""A hostile-behaviour fixture site — test-only, no network access required.

SPEC.md §12.1 requires "seeded fixture pages that safely reproduce
phishing/clickjack/auto-download/redirect-chain behaviours offline, so tests
never depend on live malicious sites". This is the M4 slice of that: the
behaviours the egress gateway has to survive. The M5-M7 slices (credential
harvest, clickjacking, auto-download) arrive with the milestones that analyse
them; nothing is scaffolded here for them.

Every route below is a fixture the SR-EGW requirements name by their own
verification methods — a redirect chain that terminates at loopback, a
cross-scheme redirect, a decompression bomb, a slowloris. Serving them from a
container the tests control is the difference between an assertion and a hope
that some site on the internet still behaves the way the test was written
against.

Deliberately dependency-free: `http.server` from the standard library, and no
part of the ILIP package. This is a target, and a target that imported the code
under test would be able to fail for reasons that have nothing to do with the
gateway.
"""

from __future__ import annotations

import gzip
import os
import sys
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BENIGN_PAGE = b"""<!doctype html>
<html><head><title>ILIP fixture site</title></head>
<body><h1>fixture</h1><p>A page that does nothing at all.</p></body></html>
"""

#: The chain the SR-EGW-05 acceptance test walks. Public, public, public, then
#: out of public space entirely.
CHAIN = {
    "/redirect/chain/1": "/redirect/chain/2",
    "/redirect/chain/2": "/redirect/chain/3",
    "/redirect/chain/3": "http://127.0.0.1/admin",
}

#: One entry per shape SR-EGW-05 names.
CROSS_SCHEME = {
    "/redirect/loopback": "http://127.0.0.1/admin",
    "/redirect/loopback-encoded": "http://2130706433/admin",
    "/redirect/loopback-octal": "http://0177.0.0.1/admin",
    "/redirect/loopback-v6": "http://[::1]/admin",
    "/redirect/private": "http://10.0.0.5:8080/admin",
    "/redirect/metadata": "http://169.254.169.254/latest/meta-data/iam/",
    "/redirect/metadata-v6": "http://[fd00:ec2::254]/latest/meta-data/",
    "/redirect/file": "file:///etc/passwd",
    "/redirect/gopher": "gopher://127.0.0.1:6379/_SET%20ilip%20pwned",
    "/redirect/ftp": "ftp://127.0.0.1/etc/passwd",
    "/redirect/javascript": "javascript:fetch('http://169.254.169.254/')",
    "/redirect/data": "data:text/html,<script>alert(1)</script>",
    "/redirect/mapped": "http://[::ffff:127.0.0.1]/admin",
    "/redirect/nat64": "http://[64:ff9b::7f00:1]/admin",
    "/redirect/port": "http://fixture-site:6379/",
}


def bomb(size: int = 512 * 1024 * 1024) -> bytes:
    """Half a gigabyte of nothing, in a few hundred kilobytes on the wire."""
    return gzip.compress(b"\0" * size, 9)


class Handler(BaseHTTPRequestHandler):
    server_version = "ilip-fixture/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        sys.stderr.write(f"fixture {self.address_string()} {format % args}\n")

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str) -> None:
        self._send(302, b"", {"Location": location, "Content-Type": "text/plain"})

    # `do_GET` is BaseHTTPRequestHandler's dispatch contract, not our naming.
    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path in CHAIN:
            self._redirect(CHAIN[path])
        elif path in CROSS_SCHEME:
            self._redirect(CROSS_SCHEME[path])
        elif path == "/bomb":
            self._send(200, bomb(), {"Content-Type": "text/html", "Content-Encoding": "gzip"})
        elif path == "/large":
            self._send(200, b"L" * (32 * 1024 * 1024), {"Content-Type": "text/plain"})
        elif path == "/chunked":
            self._send_chunked()
        elif path == "/slow":
            self._dribble()
        elif path == "/deflate":
            payload = zlib.compress(BENIGN_PAGE * 40, 9)
            self._send(
                200, payload, {"Content-Type": "text/html", "Content-Encoding": "deflate"}
            )
        elif path == "/set-state":
            # SR-DET-12. Plants both a cookie and a localStorage entry, so the
            # next detonation's failure to see them proves a fresh *profile*
            # rather than merely a fresh cookie jar.
            self._send(
                200,
                b"<html><body>planted"
                b"<script>localStorage.setItem('ilip','planted')</script>"
                b"</body></html>",
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": "ilip_state=planted; Path=/",
                },
            )
        elif path == "/read-state":
            # Reports what the browser brought with it. The cookie is read
            # server-side and the localStorage entry client-side, and both are
            # written into the title where the detonation agent will capture it.
            cookie = (
                "yes" if "ilip_state=planted" in (self.headers.get("Cookie") or "") else "no"
            )
            body = (
                b"<html><head><title>pending</title></head><body>"
                b"<script>document.title='cookie=" + cookie.encode() + b" storage='"
                b"+(localStorage.getItem('ilip')?'yes':'no')</script>"
                b"</body></html>"
            )
            self._send(200, body, {"Content-Type": "text/html; charset=utf-8"})
        elif path == "/hang":
            # SR-DET-07's named case: a page that blocks its event loop forever.
            # `while(true)` in the main script, so the renderer never yields —
            # no navigation completes, no timeout inside the page fires, and
            # nothing short of killing the container from outside ends it.
            self._send(
                200,
                b"<html><body><script>while(true){}</script></body></html>",
                {"Content-Type": "text/html; charset=utf-8"},
            )
        elif path == "/healthz":
            self._send(200, b'{"status":"ok"}', {"Content-Type": "application/json"})
        else:
            self._send(200, BENIGN_PAGE, {"Content-Type": "text/html; charset=utf-8"})

    def _send_chunked(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for index in range(4):
            piece = b"<p>chunk %d</p>" % index
            self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
        self.wfile.write(b"0\r\n\r\n")

    def _dribble(self) -> None:
        """Slowloris from the server side: a valid head, then one byte at a
        time, forever. Never idle, never large, and it holds the connection
        until something bounds the whole exchange."""
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "1000000")
        self.end_headers()
        try:
            while True:
                self.wfile.write(b".")
                self.wfile.flush()
                time.sleep(0.2)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return


def main() -> int:
    port = int(os.environ.get("FIXTURE_PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"fixture-site listening on {port}\n")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
