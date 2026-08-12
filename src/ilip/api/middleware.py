"""ASGI middleware: trace identity, access logging, baseline security headers.

Written as raw ASGI rather than ``BaseHTTPMiddleware`` so that the trace context
is bound before *anything* else runs and torn down deterministically, including
on exception paths. ``BaseHTTPMiddleware`` runs the handler in a separate task,
which breaks ``contextvars`` propagation in exactly the cases that matter for an
incident timeline.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from ilip.core.config import Environment, Settings
from ilip.core.logging import get_logger
from ilip.core.trace import bind_trace_id, clear_trace_context, new_trace_id, sanitise_trace_id

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_log = get_logger("ilip.api.access")

#: Baseline headers applied to every response. The full SR-API-10 set (including
#: a nonce-based CSP for the dashboard) lands with the UI in M9; these are the
#: parts that are correct for a JSON API today and cost nothing.
_BASE_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cache-control", b"no-store"),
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
