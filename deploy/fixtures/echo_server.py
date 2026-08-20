"""An echo server that reports exactly what reached it — test-only.

SR-EGW-06 and SR-EGW-07 are both verified by "what did the target actually
receive", and the only honest way to answer that is to be the target. This
service replies with the request headers it saw and the source address the
connection came from, as JSON.

The source address is the half that is easy to get wrong in a test and
impossible to fake here: if the submitter's IP could reach a target, it would
show up as the peer of this socket. It never can, because the connection is
opened by the gateway from the gateway's own interface — which is the property,
stated as a socket rather than as a comment.

Dependency-free by design; see `fixture_site.py`.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "ilip-echo/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        sys.stderr.write(f"echo {self.address_string()} {format % args}\n")

    # `do_GET` is BaseHTTPRequestHandler's dispatch contract, not our naming.
    def do_GET(self) -> None:
        payload = json.dumps(
            {
                "path": self.path,
                "method": self.command,
                "peer": self.client_address[0],
                "headers": {name.lower(): value for name, value in self.headers.items()},
            },
            indent=None,
            sort_keys=True,
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_POST = do_GET
    do_HEAD = do_GET


def main() -> int:
    port = int(os.environ.get("ECHO_PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"echo-server listening on {port}\n")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
