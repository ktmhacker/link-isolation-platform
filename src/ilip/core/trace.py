"""Trace identity (SR-OBS-01).

One ``trace_id`` follows an event from intake through detonation, verdict,
artifact and indicator, and appears on every log line emitted while handling it.

The ID is bound into ``structlog`` context variables rather than passed as an
argument, so a log call anywhere in the request's call stack carries it without
threading a parameter through every function.

Security note: a trace ID arriving on an inbound header is caller-controlled. On
the intake path the caller relays an attacker-influenced click, so an
unvalidated header would let an attacker merge their events into another
identity's trace, or inject control characters into logs. Adoption is therefore
off by default (``ILIP_TRUST_INBOUND_TRACE_HEADER``) and always format-checked.
"""

from __future__ import annotations

import re
from uuid import uuid4

import structlog

__all__ = [
    "TRACE_ID_KEY",
    "bind_trace_id",
    "clear_trace_context",
    "current_trace_id",
    "is_valid_trace_id",
    "new_trace_id",
    "sanitise_trace_id",
]

TRACE_ID_KEY = "trace_id"

#: 32 lowercase hex characters — a UUID4 without separators. Deliberately
#: narrow: no dashes, no uppercase, no unbounded length. Anything else is
#: rejected rather than normalised, so there is exactly one representation.
_TRACE_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")


def new_trace_id() -> str:
    return uuid4().hex


def is_valid_trace_id(value: str | None) -> bool:
    return bool(value) and _TRACE_ID_PATTERN.match(value or "") is not None


def sanitise_trace_id(value: str | None) -> str:
    """Return ``value`` if it is a well-formed trace ID, else a fresh one."""
    return value if is_valid_trace_id(value) else new_trace_id()  # type: ignore[return-value]


def bind_trace_id(trace_id: str) -> None:
    structlog.contextvars.bind_contextvars(**{TRACE_ID_KEY: trace_id})


def current_trace_id() -> str | None:
    value = structlog.contextvars.get_contextvars().get(TRACE_ID_KEY)
    return value if isinstance(value, str) else None


def clear_trace_context() -> None:
    structlog.contextvars.clear_contextvars()
