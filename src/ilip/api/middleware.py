"""ASGI middleware: trace identity, access logging, baseline security headers.

Written as raw ASGI rather than ``BaseHTTPMiddleware`` so that the trace context
is bound before *anything* else runs and torn down deterministically, including
on exception paths. ``BaseHTTPMiddleware`` runs the handler in a separate task,
which breaks ``contextvars`` propagation in exactly the cases that matter for an
incident timeline.
"""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from ilip.core.config import Environment, Settings
from ilip.core.logging import get_logger
from ilip.core.trace import (
    bind_trace_id,
    clear_trace_context,
    current_trace_id,
    new_trace_id,
    sanitise_trace_id,
)

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_log = get_logger("ilip.api.access")

#: SR-API-10, applied to every response including the error paths.
#:
#: The CSP is the strictest one that exists: this API returns JSON, so it needs
#: no script, style, image or frame source at all. A policy of `default-src
#: 'none'` matters even for a JSON endpoint, because the response an attacker
#: wants rendered is the one served with the wrong content type — a reflected
#: value in an error body, opened directly in a browser. `frame-ancestors` and
#: `X-Frame-Options` both appear: the first is the standard, the second is what
#: older browsers obey, and they disagree about nothing here.
#:
#: M9 replaces this for the dashboard's HTML with a nonce-based policy. It does
#: not relax it for the API.
_BASE_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cache-control", b"no-store"),
    (
        b"content-security-policy",
        b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    ),
)

_HSTS = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")


class TraceContextMiddleware:
    """Bind a ``trace_id`` for the lifetime of the request and echo it back."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self._app = app
        self._settings = settings
        self._header = settings.trace_header.lower().encode("latin-1")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        trace_id = self._resolve_trace_id(scope)
        clear_trace_context()
        bind_trace_id(trace_id)

        started = time.perf_counter()
        status_holder: dict[str, int] = {}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = int(message["status"])
                headers: list[tuple[bytes, bytes]] = list(message.get("headers") or [])
                headers.append((self._header, trace_id.encode("ascii")))
                message["headers"] = headers
            await send(message)

        try:
            await self._app(scope, receive, send_wrapper)
        finally:
            duration_ms = (time.perf_counter() - started) * 1000
            _log.info(
                "http_request",
                method=scope.get("method"),
                path=scope.get("path"),
                status=status_holder.get("status"),
                duration_ms=round(duration_ms, 2),
            )
            clear_trace_context()

    def _resolve_trace_id(self, scope: Scope) -> str:
        if not self._settings.trust_inbound_trace_header:
            return new_trace_id()
        for key, value in scope.get("headers") or []:
            if key == self._header:
                # Rejected rather than normalised if malformed: see core.trace.
                return sanitise_trace_id(value.decode("latin-1", errors="replace"))
        return new_trace_id()


class RequestLimitsMiddleware:
    """Refuse oversized requests before a handler sees them (SR-API-08).

    Two caps, and the second is the one that is usually missing:

    * **``Content-Length``** is checked first, so an oversized upload is refused
      with 413 without reading a byte of it.
    * **The body is counted as it streams.** A chunked request carries no
      declared length, so a length check alone is a control an attacker skips by
      omitting a header. The wrapper below tallies what actually arrives and
      stops the moment the cap is passed.

    The request target is capped too. A path or query longer than the URL limit
    cannot be a legitimate call to this API, and an unbounded one is a cheap way
    to make every log line enormous.

    Written as raw ASGI so it applies to routes, to 404s, and to requests that
    never reach a handler at all — the ones this is most needed for.
    """

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self._app = app
        self._max_body = settings.max_request_body_bytes
        # The target is a URL plus room for a query string; the same order of
        # magnitude as the URL cap, not the body cap.
        self._max_target = settings.max_url_length * 2

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        target_length = len(scope.get("raw_path") or b"") + len(
            scope.get("query_string") or b""
        )
        if target_length > self._max_target:
            await _refuse(send, 414, "uri_too_long", "the request target is too long")
            return

        headers = dict(scope.get("headers") or [])
        declared = headers.get(b"content-length")
        if declared is not None:
            try:
                if int(declared) > self._max_body:
                    await _refuse(
                        send, 413, "payload_too_large", "the request body is too large"
                    )
                    return
            except ValueError:
                await _refuse(send, 400, "invalid_request", "malformed Content-Length")
                return

        received = 0
        exceeded = False

        async def counting_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body") or b"")
                if received > self._max_body:
                    exceeded = True
                    # Reported as a disconnect so the handler stops reading and
                    # unwinds; the response below is what the client sees.
                    return {"type": "http.disconnect"}
            return message

        sent_response = False

        async def guarded_send(message: Message) -> None:
            nonlocal sent_response
            if exceeded:
                return
            sent_response = True
            await send(message)

        await self._app(scope, counting_receive, guarded_send)
        if exceeded and not sent_response:
            await _refuse(send, 413, "payload_too_large", "the request body is too large")


async def _refuse(send: Send, status_code: int, code: str, message: str) -> None:
    """Emit a uniform error body from the ASGI layer.

    Duplicates the shape built by `ilip.api.errors` rather than importing it:
    these refusals happen before the application is entered, where no exception
    handler is installed and no `Request` exists. `tests/unit/api/` asserts the
    two shapes agree.
    """
    trace_id = current_trace_id() or "no-trace"
    body = json.dumps(
        {"error": {"code": code, "message": message, "trace_id": trace_id}}
    ).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                *_BASE_SECURITY_HEADERS,
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class SecurityHeadersMiddleware:
    """Apply baseline response headers (SR-API-10, partial)."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self._app = app
        self._headers = list(_BASE_SECURITY_HEADERS)
        if settings.environment is not Environment.dev:
            # Only meaningful over TLS; asserting it on a plaintext dev listener
            # would be theatre.
            self._headers.append(_HSTS)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers: list[tuple[bytes, bytes]] = list(message.get("headers") or [])
                present = {key.lower() for key, _ in headers}
                headers.extend((k, v) for k, v in self._headers if k not in present)
                message["headers"] = headers
            await send(message)

        await self._app(scope, receive, send_wrapper)
