"""Structured logging (SR-OBS-01, SR-OBS-05).

Every line is JSON in production, carries the ``trace_id`` bound for the current
context, and passes through a scrubber before rendering.

The scrubber does two independent things:

* **Key-based redaction** — any key that looks like a credential is replaced,
  regardless of its value. This catches the common case of logging a dict that
  happens to contain ``{"authorization": ...}``.
* **Value-based redaction** — the concrete configured secret values are
  registered at startup and replaced wherever they appear in any string. This
  catches the case key-based redaction cannot: a secret interpolated into a
  message or an exception string (``asyncpg`` puts the DSN in connection
  errors).

Neither alone is sufficient, which is why both run.

URLs are *not* redacted: analysed URLs are the subject matter of this platform
and must be logged. They are marked with a ``sensitivity`` field so downstream
log pipelines can apply their own handling policy (SPEC.md §7.12).
"""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import MutableMapping
from typing import Any, cast

import structlog
from structlog.typing import EventDict, Processor, WrappedLogger

from ilip.__about__ import BUILD_SHA, __version__
from ilip.core.config import LogFormat, Settings

__all__ = ["SecretScrubber", "configure_logging", "get_logger"]

REDACTED = "[REDACTED]"

#: Keys whose *values* are never safe to log.
_SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)("
    r"pass(word|wd|phrase)?"
    r"|secret"
    r"|token"
    r"|api[_-]?key"
    r"|access[_-]?key"
    r"|authorization"
    r"|auth[_-]?header"
    r"|cookie"
    r"|credential"
    r"|private[_-]?key"
    r"|session[_-]?id"
    r"|dsn"
    r")"
)

#: Recursion guards. Log payloads can originate from attacker-influenced data
#: (M6 onwards); scrubbing must not become the DoS.
_MAX_DEPTH = 6
_MAX_ITEMS = 200


class SecretScrubber:
    """structlog processor that removes credential material from the event dict."""

    def __init__(self, secret_values: frozenset[str] = frozenset()) -> None:
        # Longest first: if one secret is a substring of another, redact the
        # larger match before the smaller one can fragment it.
        self._secrets = tuple(sorted(secret_values, key=len, reverse=True))

    def __call__(
        self, logger: WrappedLogger, method_name: str, event_dict: EventDict
    ) -> EventDict:
        del logger, method_name
        # At depth 0 the depth guard cannot fire, so this is always a mapping.
        scrubbed = self._scrub_mapping(event_dict, depth=0)
        return cast("EventDict", scrubbed)

    # -- internals ---------------------------------------------------------------

    def _scrub_mapping(self, mapping: MutableMapping[str, Any], depth: int) -> Any:
        if depth > _MAX_DEPTH:
            return "[TRUNCATED:depth]"
        out: dict[str, Any] = {}
        for index, (key, value) in enumerate(mapping.items()):
            if index >= _MAX_ITEMS:
                out["[TRUNCATED]"] = f"{len(mapping) - _MAX_ITEMS} more keys"
                break
            if isinstance(key, str) and _SENSITIVE_KEY_PATTERN.search(key):
                out[key] = REDACTED
                continue
            out[key] = self._scrub_value(value, depth + 1)
        return out

    def _scrub_value(self, value: Any, depth: int) -> Any:
        if depth > _MAX_DEPTH:
            return "[TRUNCATED:depth]"
        if isinstance(value, str):
            return self._scrub_string(value)
        if isinstance(value, MutableMapping):
            return self._scrub_mapping(value, depth)
        if isinstance(value, (list, tuple, set)):
            items = list(value)[:_MAX_ITEMS]
            return [self._scrub_value(item, depth + 1) for item in items]
        if isinstance(value, BaseException):
            return self._scrub_string(f"{type(value).__name__}: {value}")
        return value

    def _scrub_string(self, value: str) -> str:
        for secret in self._secrets:
            if secret in value:
                value = value.replace(secret, REDACTED)
        return value


def _add_service_context(
    logger: WrappedLogger, method_name: str, event_dict: EventDict
) -> EventDict:
    del logger, method_name
    event_dict.setdefault("service", _SERVICE_NAME)
    event_dict.setdefault("env", _ENVIRONMENT)
    event_dict.setdefault("version", __version__)
    if BUILD_SHA != "unknown":
        event_dict.setdefault("build_sha", BUILD_SHA)
    return event_dict


_SERVICE_NAME = "ilip"
_ENVIRONMENT = "dev"


def configure_logging(settings: Settings) -> None:
    """Install the logging pipeline. Idempotent; safe to call in every test."""
    global _SERVICE_NAME, _ENVIRONMENT
    _SERVICE_NAME = settings.service_name
    _ENVIRONMENT = settings.environment.value

    scrubber = SecretScrubber(settings.secret_values())

    shared: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _add_service_context,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        # Scrub last, so anything added by an earlier processor (including
        # rendered exception text) is covered.
        scrubber,
    ]

    renderer: Processor = (
        structlog.processors.JSONRenderer(sort_keys=True)
        if settings.resolved_log_format is LogFormat.json
        else structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty())
    )

    structlog.configure(
        processors=[*shared, renderer],
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.getLevelName(settings.log_level.upper())
            if isinstance(logging.getLevelName(settings.log_level.upper()), int)
            else logging.INFO
        ),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=False,
    )

    _route_stdlib_logging(shared, renderer, settings)


def _route_stdlib_logging(
    shared: list[Processor], renderer: Processor, settings: Settings
) -> None:
    """Send uvicorn/asyncio logs through the same pipeline.

    Without this, third-party libraries bypass the scrubber — which is exactly
    where an unredacted DSN would surface (SR-OBS-05).
    """
    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared,
        processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta, renderer],
    )
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(formatter)

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(settings.log_level.upper())

    # uvicorn installs its own handlers; strip them so nothing escapes the pipeline.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "asyncio"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.propagate = True


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)  # type: ignore[no-any-return]
