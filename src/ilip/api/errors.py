"""Uniform error responses — SR-API-05.

Every error this API returns has the same shape::

    {"error": {"code": "...", "message": "...", "trace_id": "..."}}

and none of them contains a stack trace, a SQL fragment, an internal hostname,
a DSN, or a driver's exception text. The requirement is usually read as "turn
debug off", but debug-off only covers the framework's own 500 page. The leaks
that survive it are the ones a handler produces on purpose: an
``IntegrityError`` stringified into a message, a ``ConnectionRefusedError``
naming the database host, a validation error echoing the submitted value back
with a documentation link.

So the rules here are structural rather than a matter of care at each call site:

* **The 500 handler never sees a message it did not write.** The exception is
  logged with its type and the trace id; the client gets a fixed sentence.
* **Validation errors report *where* and *what kind*, never *what*.** Pydantic's
  default body includes ``input`` — the submitted value — which turns a 422 into
  a reflection of attacker-controlled content into whatever reads the response.
  The field path and the error type are enough for a client to fix its request.
* **The trace id is returned.** It is the one piece of internal state that is
  safe to give out and the only one that makes a support conversation possible:
  the operator can find every log line for the request without the reporter
  having to describe it.

``HTTPException`` details raised inside this codebase are written to be safe to
return, and the authorisation layer's ``401``/``403`` wording is deliberately
uninformative about which credential existed.
"""

from __future__ import annotations

import enum
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from ilip.core.logging import get_logger
from ilip.core.trace import current_trace_id

__all__ = ["ErrorCode", "error_response", "install_error_handlers"]

_log = get_logger("ilip.api.errors")

#: The one sentence a client gets when something unexpected broke. Fixed text:
#: anything derived from the exception is a leak waiting for the right bug.
_INTERNAL_MESSAGE = "the request could not be completed"


class ErrorCode(enum.StrEnum):
    """Machine-readable error codes. Stable; clients branch on these."""

    unauthenticated = "unauthenticated"
    forbidden = "forbidden"
    not_found = "not_found"
    invalid_request = "invalid_request"
    url_rejected = "url_rejected"
    conflict = "conflict"
    payload_too_large = "payload_too_large"
    uri_too_long = "uri_too_long"
    rate_limited = "rate_limited"
    backpressure = "backpressure"
    unavailable = "unavailable"
    internal = "internal"


def error_response(
    *,
    status_code: int,
    code: ErrorCode,
    message: str,
    headers: dict[str, str] | None = None,
    extra: dict[str, Any] | None = None,
) -> JSONResponse:
    """Build the one error shape this API returns."""
    body: dict[str, Any] = {
        "error": {
            "code": code.value,
            "message": message,
            "trace_id": current_trace_id() or "no-trace",
        }
    }
    if extra:
        # Only ever fields this codebase chose to publish — a limit, a
        # retry-after, a scope name. Never anything derived from an exception.
        body["error"].update(extra)
    return JSONResponse(status_code=status_code, content=body, headers=headers)


#: HTTP status → the code returned with it, for exceptions raised as
#: `HTTPException` without an explicit code.
_STATUS_CODES: dict[int, ErrorCode] = {
    status.HTTP_400_BAD_REQUEST: ErrorCode.invalid_request,
    status.HTTP_401_UNAUTHORIZED: ErrorCode.unauthenticated,
    status.HTTP_403_FORBIDDEN: ErrorCode.forbidden,
    status.HTTP_404_NOT_FOUND: ErrorCode.not_found,
    status.HTTP_405_METHOD_NOT_ALLOWED: ErrorCode.invalid_request,
    status.HTTP_409_CONFLICT: ErrorCode.conflict,
    status.HTTP_413_CONTENT_TOO_LARGE: ErrorCode.payload_too_large,
    status.HTTP_414_URI_TOO_LONG: ErrorCode.uri_too_long,
    status.HTTP_422_UNPROCESSABLE_CONTENT: ErrorCode.invalid_request,
    status.HTTP_429_TOO_MANY_REQUESTS: ErrorCode.rate_limited,
    status.HTTP_503_SERVICE_UNAVAILABLE: ErrorCode.unavailable,
}


def install_error_handlers(app: FastAPI) -> None:
    """Replace FastAPI's default error bodies with the uniform one."""

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        del request
        code = _STATUS_CODES.get(exc.status_code, ErrorCode.invalid_request)
        detail = exc.detail if isinstance(exc.detail, str) else code.value
        return error_response(
            status_code=exc.status_code,
            code=code,
            message=detail,
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        del request
        fields = [
            {
                "location": ".".join(str(part) for part in error.get("loc", ())),
                "problem": str(error.get("type", "invalid")),
            }
            for error in exc.errors()
        ]
        return error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code=ErrorCode.invalid_request,
            message="the request body did not match the expected schema",
            extra={"fields": fields},
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        # Type only. The message may name a host, embed a DSN, or quote the SQL
        # that failed; the log scrubber is the second layer here, not the first.
        _log.error(
            "unhandled_exception",
            error_type=type(exc).__name__,
            path=request.url.path,
            method=request.method,
        )
        return error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code=ErrorCode.internal,
            message=_INTERNAL_MESSAGE,
        )
