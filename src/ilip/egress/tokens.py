"""Per-job egress tokens.

SPEC.md §4 (EGW-1) and §6.2: the gateway "accepts connections **only** from the
detonation network, requires a per-job token, and enforces destination policy
independent of who asks". This module is the second clause. The third is the
important one and lives in :mod:`ilip.egress.policy` — a valid token buys the
right to *make a request*, never the right to reach a particular destination.

**Why a token at all, given the network already restricts who can connect?**
Because the network boundary answers "which container" and the token answers
"which job", and only the second makes the connection log attributable. Without
it, every line in the gateway's log says "something on the detonation network"
and SR-EGW-08's trace ID has nothing to carry. It also bounds the blast radius
in time: a container that outlives its job — a supervisor bug, a hung teardown —
holds a token that has already expired.

**Why HMAC rather than a stored token?** A gateway that has to consult Redis to
authorise a request is a gateway that fails when Redis does, and SR-EGW-11 says
the failure mode must be *no egress*, not *no analysis*. A self-contained token
lets the gateway keep enforcing policy while the control plane is down, and the
control plane is on a network the gateway cannot reach anyway — which is the
point of the topology. Revocation is therefore by expiry alone, and the TTL is
short for that reason.

The signing key is the same on both sides and is issued to the supervisor, never
to the sandbox: SUP-1 mints the token and writes it into the job descriptor
(SR-DET-02 lists ``egress_token`` as one of the five permitted fields), and DET-1
presents it without being able to mint another.
"""

from __future__ import annotations

import base64
import datetime as dt
import enum
import hashlib
import hmac
from dataclasses import dataclass
from typing import Final

__all__ = [
    "TOKEN_HEADER",
    "EgressToken",
    "TokenRejection",
    "issue_token",
    "verify_token",
]

#: Presented on the proxy request. Stripped before anything leaves the gateway —
#: see :data:`ilip.egress.fingerprint.IDENTITY_HEADERS`.
TOKEN_HEADER: Final[str] = "x-ilip-egress-token"  # noqa: S105 - a header name, not a secret

_VERSION: Final[str] = "v1"
_SEPARATOR: Final[str] = "."


class TokenRejection(enum.StrEnum):
    """Why a presented token was not accepted.

    Recorded in the connection log; **not** returned to the caller, which gets
    an undifferentiated 403. Telling a caller that its token was well-formed but
    expired, rather than simply invalid, is telling an attacker which half of a
    forgery attempt was working.
    """

    absent = "absent"
    malformed = "malformed"
    bad_signature = "bad_signature"
    expired = "expired"
    not_configured = "not_configured"


class EgressTokenError(Exception):
    def __init__(self, rejection: TokenRejection) -> None:
        super().__init__(rejection.value)
        self.rejection = rejection


@dataclass(frozen=True, slots=True)
class EgressToken:
    job_id: str
    trace_id: str
    expires_at: dt.datetime


def issue_token(
    *,
    secret: str,
    job_id: str,
    trace_id: str,
    ttl: dt.timedelta,
    now: dt.datetime | None = None,
) -> str:
    """Mint a token for one job. Called by the supervisor (M5), not by the API."""
    if not secret:
        raise EgressTokenError(TokenRejection.not_configured)
    issued = now or dt.datetime.now(dt.UTC)
    expiry = int((issued + ttl).timestamp())
    payload = _SEPARATOR.join((_VERSION, _b64(job_id), _b64(trace_id), str(expiry)))
    return f"{payload}{_SEPARATOR}{_sign(secret, payload)}"


def verify_token(
    token: str | None,
    *,
    secret: str | None,
    now: dt.datetime | None = None,
) -> EgressToken:
    """Validate a presented token, or raise :class:`EgressTokenError`.

    Fail-closed in the literal sense: an unconfigured signing key rejects every
    token rather than accepting every token, so a gateway deployed without its
    secret is a gateway with no egress rather than an open proxy.
    """
    if not secret:
        raise EgressTokenError(TokenRejection.not_configured)
    if not token:
        raise EgressTokenError(TokenRejection.absent)

    parts = token.split(_SEPARATOR)
    if len(parts) != 5 or parts[0] != _VERSION:
        raise EgressTokenError(TokenRejection.malformed)
    version, job_b64, trace_b64, expiry_text, signature = parts

    payload = _SEPARATOR.join((version, job_b64, trace_b64, expiry_text))
    # Signature before expiry, and in constant time. Parsing an unverified
    # payload is how a signature check ends up being performed on data the
    # attacker chose the shape of.
    if not hmac.compare_digest(signature, _sign(secret, payload)):
        raise EgressTokenError(TokenRejection.bad_signature)

    try:
        expiry = int(expiry_text)
        job_id = _unb64(job_b64)
        trace_id = _unb64(trace_b64)
    except (ValueError, UnicodeDecodeError) as exc:
        raise EgressTokenError(TokenRejection.malformed) from exc

    expires_at = dt.datetime.fromtimestamp(expiry, tz=dt.UTC)
    if (now or dt.datetime.now(dt.UTC)) >= expires_at:
        raise EgressTokenError(TokenRejection.expired)

    return EgressToken(job_id=job_id, trace_id=trace_id, expires_at=expires_at)


def _sign(secret: str, payload: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _b64(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def _unb64(value: str) -> str:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding).decode("utf-8")
