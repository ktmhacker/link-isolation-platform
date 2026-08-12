"""OIDC Authorization Code + PKCE, and ID-token validation — SR-ID-01.

This module does two separable jobs, and keeps them separable on purpose:

1. **PKCE** — prove that the client redeeming an authorization code is the same
   client that requested it. Without it, an authorization code intercepted on the
   redirect (a malicious app registered for the same custom scheme, a proxy, a
   leaked ``Referer``) is directly redeemable.
2. **ID-token validation** — decide whether a token really came from the IdP and
   really describes this login. Every one of ``iss``, ``aud``, ``exp``,
   ``nonce`` and the signature is checked, because each of them individually is
   the whole of the security in some attack:

   * no signature check → anyone mints tokens;
   * no ``iss`` check → a *different* IdP's valid token is accepted;
   * no ``aud`` check → a token minted for a *different relying party* on the
     same IdP is accepted, which is the classic confused-deputy in federated
     login and the reason "but it's signed by our IdP" is not sufficient;
   * no ``exp`` check → yesterday's token works forever;
   * no ``nonce`` check → a token captured from an earlier login is replayable.

**Algorithm confusion is refused structurally.** The permitted algorithms are a
fixed allowlist, and the key is resolved from the JWKS by ``kid`` before
verification. A token whose header says ``alg: none`` or ``alg: HS256`` is
rejected without ever reaching a verification routine that could be tricked into
treating an RSA *public* key as an HMAC *secret* — the bug that broke a
generation of JWT libraries.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import hmac
import secrets
from typing import Any, Final
from urllib.parse import urlencode

import jwt
from jwt import PyJWK, PyJWKSet

__all__ = [
    "ALLOWED_ID_TOKEN_ALGORITHMS",
    "AuthorizationRequest",
    "IdTokenClaims",
    "OidcError",
    "PkceError",
    "PkcePair",
    "build_authorization_url",
    "generate_pkce_pair",
    "resolve_signing_key",
    "validate_id_token",
    "verify_pkce",
]

#: Asymmetric only. A symmetric algorithm here would mean the verification key
#: and the signing key are the same value, so anyone who can verify can forge.
ALLOWED_ID_TOKEN_ALGORITHMS: Final[tuple[str, ...]] = ("RS256", "RS384", "RS512", "ES256")

#: Tolerance for clock skew between us and the IdP. Deliberately small: every
#: second here is a second an expired token keeps working.
DEFAULT_LEEWAY = dt.timedelta(seconds=30)

_MIN_VERIFIER_LENGTH = 43  # RFC 7636 §4.1
_MAX_VERIFIER_LENGTH = 128


class OidcError(Exception):
    """An ID token was rejected.

    Carries a reason for the audit log. The reason is deliberately *not* returned
    to the browser: "wrong audience" tells an attacker their token was otherwise
    valid, which is a meaningful hint about what to fix.
    """


class PkceError(OidcError):
    """A PKCE verifier did not match its challenge."""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


@dataclasses.dataclass(frozen=True, slots=True)
class PkcePair:
    """A PKCE verifier and its S256 challenge.

    The verifier is the secret half and never leaves the server; only the
    challenge goes to the IdP in the authorization request.
    """

    verifier: str
    challenge: str
    method: str = "S256"

    def __repr__(self) -> str:
        return f"PkcePair(challenge={self.challenge!r}, verifier=<redacted>)"


def generate_pkce_pair() -> PkcePair:
    """Create a fresh PKCE pair using S256.

    ``plain`` is not offered. RFC 7636 permits it, and it provides no protection
    whatsoever when the authorization request is the thing being intercepted —
    the challenge *is* the verifier.
    """
    verifier = secrets.token_urlsafe(64)[:_MAX_VERIFIER_LENGTH]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return PkcePair(verifier=verifier, challenge=_b64url(digest))


def verify_pkce(verifier: str, challenge: str) -> None:
    """Check a verifier against the challenge sent to the IdP.

    Raises :class:`PkceError` on any mismatch, including a malformed verifier —
    a verifier that is too short weakens the proof to a guessable value, so
    length is validated rather than assumed.
    """
    if not (_MIN_VERIFIER_LENGTH <= len(verifier) <= _MAX_VERIFIER_LENGTH):
        raise PkceError("PKCE verifier has an invalid length")

    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    if not hmac.compare_digest(_b64url(digest), challenge):
        raise PkceError("PKCE verifier does not match the challenge")


@dataclasses.dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    """The server-side half of an authorization request.

    ``state`` and ``nonce`` are stored here and compared on the way back.
    ``state`` defends the redirect against CSRF; ``nonce`` binds the returned ID
    token to *this* login attempt. They are separate values because they defend
    different things and are checked at different points.
    """

    state: str
    nonce: str
    pkce: PkcePair
    redirect_uri: str
    created_at: dt.datetime


def build_authorization_url(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    scopes: tuple[str, ...] = ("openid", "profile", "email"),
    now: dt.datetime,
) -> tuple[str, AuthorizationRequest]:
    """Build the IdP redirect and the server-side state to check the reply against."""
    pkce = generate_pkce_pair()
    request = AuthorizationRequest(
        state=secrets.token_urlsafe(32),
        nonce=secrets.token_urlsafe(32),
        pkce=pkce,
        redirect_uri=redirect_uri,
        created_at=now,
    )
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": request.state,
            "nonce": request.nonce,
            "code_challenge": pkce.challenge,
            "code_challenge_method": pkce.method,
        }
    )
    return f"{authorization_endpoint}?{query}", request


@dataclasses.dataclass(frozen=True, slots=True)
class IdTokenClaims:
    """The validated claims. Constructed only by :func:`validate_id_token`."""

    subject: str
    issuer: str
    audience: str
    expires_at: dt.datetime
    issued_at: dt.datetime
    nonce: str
    email: str | None = None
    raw: dict[str, Any] = dataclasses.field(default_factory=dict, repr=False)


def resolve_signing_key(token: str, jwks: PyJWKSet) -> PyJWK:
    """Find the JWKS key matching the token's ``kid``, supporting rotation.

    The ``kid`` is read from the *unverified* header, which is safe here and only
    here: it selects which public key to try, and a wrong choice can only cause
    verification to fail. Nothing else is trusted from an unverified header.

    Key rotation works by the IdP publishing the new key alongside the old one;
    this looks the token's key up by ``kid`` each time rather than caching "the"
    key, so a rotation does not invalidate sessions mid-flight.
    """
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise OidcError("id token header is unreadable") from exc

    algorithm = header.get("alg")
    if algorithm not in ALLOWED_ID_TOKEN_ALGORITHMS:
        # Checked before key selection so `alg: none` and HMAC confusion never
        # reach a verifier at all.
        raise OidcError(f"id token algorithm {algorithm!r} is not permitted")

    kid = header.get("kid")
    if not kid:
        raise OidcError("id token has no kid; cannot select a signing key")

    for key in jwks.keys:
        if key.key_id == kid:
            return key
    raise OidcError("id token kid does not match any published signing key")


def _claim_as_datetime(claims: dict[str, Any], name: str) -> dt.datetime:
    raw = claims.get(name)
    if raw is None:
        raise OidcError(f"id token is missing {name}")
    try:
        return dt.datetime.fromtimestamp(int(raw), tz=dt.UTC)
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise OidcError(f"id token has an unusable {name}") from exc


def _verify_time_claims(
    claims: dict[str, Any], *, now: dt.datetime, leeway: dt.timedelta
) -> None:
    """Check ``exp``, ``nbf`` and ``iat`` against an injected clock.

    Done here rather than left to PyJWT so that ``now`` is genuinely the time the
    decision is made against — which is what makes expiry testable at all.
    """
    if now.tzinfo is None:
        raise OidcError("validation clock must be timezone-aware")

    if now - leeway >= _claim_as_datetime(claims, "exp"):
        raise OidcError("id token rejected: ExpiredSignatureError")

    if "nbf" in claims and now + leeway < _claim_as_datetime(claims, "nbf"):
        raise OidcError("id token rejected: ImmatureSignatureError")

    # An `iat` meaningfully in the future means our clock and the IdP's disagree
    # by more than the tolerance. Accepting it would extend the token's usable
    # life by the size of the skew.
    if _claim_as_datetime(claims, "iat") - leeway > now:
        raise OidcError("id token rejected: issued in the future")


def validate_id_token(
    token: str,
    *,
    jwks: PyJWKSet,
    issuer: str,
    audience: str,
    nonce: str,
    now: dt.datetime,
    leeway: dt.timedelta = DEFAULT_LEEWAY,
) -> IdTokenClaims:
    """Fully validate an ID token (SR-ID-01).

    Checks signature, ``iss``, ``aud``, ``exp``, ``iat`` and ``nonce``. Raises
    :class:`OidcError` — one exception type for every failure, so a caller cannot
    accidentally turn the reason into an oracle for the browser.
    """
    key = resolve_signing_key(token, jwks)

    try:
        claims = jwt.decode(
            token,
            key=key,
            algorithms=list(ALLOWED_ID_TOKEN_ALGORITHMS),
            audience=audience,
            issuer=issuer,
            options={
                "require": ["iss", "aud", "exp", "iat", "sub"],
                "verify_signature": True,
                "verify_aud": True,
                "verify_iss": True,
                # Time is checked below against the injected `now`, not against
                # the process clock. PyJWT compares `exp` and `iat` to
                # `datetime.now()` internally and offers no way to override it,
                # so leaving these on would make the `now` argument a lie: the
                # caller would pass a timestamp that silently did nothing, and
                # the expiry tests would pass or fail depending on what time the
                # suite happened to run.
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )
    except jwt.PyJWTError as exc:
        raise OidcError(f"id token rejected: {type(exc).__name__}") from exc

    _verify_time_claims(claims, now=now, leeway=leeway)

    # PyJWT does not know about `nonce`; it is an OIDC concept, not a JWT one.
    # Without this the token is valid but not bound to *this* login, so one
    # captured earlier can be replayed into a fresh session.
    presented = claims.get("nonce")
    if not presented or not hmac.compare_digest(str(presented), nonce):
        raise OidcError("id token nonce does not match this authentication request")

    return IdTokenClaims(
        subject=str(claims["sub"]),
        issuer=str(claims["iss"]),
        audience=audience,
        expires_at=dt.datetime.fromtimestamp(claims["exp"], tz=dt.UTC),
        issued_at=dt.datetime.fromtimestamp(claims["iat"], tz=dt.UTC),
        nonce=str(presented),
        email=claims.get("email"),
        raw=dict(claims),
    )
