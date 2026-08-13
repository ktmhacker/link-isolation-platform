"""Authentication and per-endpoint authorisation for the API.

This is where stages 1 to 3 meet the wire. A request arrives with a credential;
it leaves as a :class:`Principal` or it does not proceed.

**One decision point, reached one way.** Every protected route declares the
permission it needs via :func:`require`. Nothing re-derives a role, and nothing
reads one off the request — :class:`Principal` cannot be constructed from
request fields at all (SR-ID-07), so the guarantee is structural rather than a
convention endpoints have to remember.

**401 and 403 mean different things and are both safe to distinguish.** 401 is
"I do not know who you are", 403 is "I know, and no". Collapsing them into one
status is sometimes proposed as anti-enumeration, but it breaks every legitimate
client's retry logic while telling an attacker nothing they cannot learn by
presenting a credential they already hold. What must *not* leak is which
credential existed — and that is handled a layer down, where
:class:`InvalidToken` and :class:`SessionExpired` are already indistinguishable
across their causes.

**Authorisation failures are audited.** A 403 is a security event: it is someone
authenticated reaching for something they cannot have. Auditing only successes
produces a log in which a probing insider is invisible.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from ilip.api.state import Store
from ilip.audit.chain import AuditAction, AuditOutcome
from ilip.core.config import Settings
from ilip.core.trace import current_trace_id
from ilip.identity.rbac import Permission, Principal, PrincipalKind, principal_allows
from ilip.identity.sessions import SessionExpired, hash_session_id, resolve_session
from ilip.identity.tokens import InvalidToken, parse_token, verify_token

__all__ = [
    "SESSION_COOKIE",
    "PrincipalDep",
    "SettingsDep",
    "StoreDep",
    "authenticated_principal",
    "get_store",
    "now",
    "require",
    "trace_id",
]

#: Named without a host prefix; the `__Host-` prefix is added in M9 with the
#: dashboard, where cookies are actually set by a browser flow.
SESSION_COOKIE = "ilip_session"

_UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="authentication required",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_store(request: Request) -> Store:
    return request.app.state.store  # type: ignore[no-any-return]


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


def now() -> dt.datetime:
    """The server clock, in one place so tests can pin it."""
    return dt.datetime.now(dt.UTC)


def trace_id() -> str:
    """The current request's trace id, or a marker if the middleware is absent."""
    return current_trace_id() or "no-trace"


#: Dependency aliases. `Annotated` rather than a `Depends(...)` default: the
#: default form evaluates the call at import time, which ruff flags (B008) and
#: which genuinely bites when the dependency is anything but a pure factory.
StoreDep = Annotated[Store, Depends(get_store)]
SettingsDep = Annotated[Settings, Depends(get_settings_dep)]


def authenticated_principal(
    request: Request,
    store: StoreDep,
    settings: SettingsDep,
) -> Principal:
    """Resolve the caller's credential into a :class:`Principal`.

    Two credential types, checked in a fixed order. A request carrying both is
    refused rather than resolved by precedence: it is either a confused client or
    an attempt to have one credential authenticate and the other authorise, and
    guessing which is not this layer's job.
    """
    header = request.headers.get("authorization")
    cookie = request.cookies.get(SESSION_COOKIE)

    if header and cookie:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="present one credential, not two",
        )

    if header:
        return _principal_from_bearer(header, store=store, settings=settings)
    if cookie:
        return _principal_from_session(cookie, store=store)
    raise _UNAUTHENTICATED


def _principal_from_bearer(header: str, *, store: Store, settings: Settings) -> Principal:
    scheme, _, presented = header.partition(" ")
    if scheme.lower() != "bearer" or not presented:
        raise _UNAUTHENTICATED

    try:
        parsed = parse_token(presented)
        record = store.tokens.get(parsed.key_id)
        if record is None:
            raise InvalidToken("token not recognised")
        verified = verify_token(
            presented,
            record,
            environment=settings.environment,
            now=now(),
            client_ip=request_client_ip(),
        )
    except InvalidToken:
        raise _UNAUTHENTICATED from None

    return Principal(
        subject_id=verified.subject_id,
        kind=PrincipalKind.machine_token,
        role=verified.role,
        scopes=verified.scopes,
        token_id=verified.token_id,
    )


def request_client_ip() -> str | None:
    """Placeholder for the source address.

    Returns ``None`` until M4 puts the reverse proxy in front of the API and
    establishes which forwarded header can be trusted. Returning a
    client-supplied address before then would let a caller satisfy their own
    token's IP allowlist by setting a header, which is worse than not checking.
    """
    return None


def _principal_from_session(presented: str, *, store: Store) -> Principal:
    record = store.sessions.get(hash_session_id(presented))
    if record is None:
        raise _UNAUTHENTICATED
    try:
        principal, touched = resolve_session(presented, record, now=now())
    except SessionExpired:
        raise _UNAUTHENTICATED from None
    store.sessions[touched.session_id_hash] = touched
    return principal


PrincipalDep = Annotated[Principal, Depends(authenticated_principal)]


def require(permission: Permission) -> Callable[..., Principal]:
    """Dependency factory: allow the request only if the caller holds ``permission``.

    Returns the principal so routes do not have to resolve it twice.
    """

    def _dependency(principal: PrincipalDep, store: StoreDep) -> Principal:
        if not principal_allows(principal, permission):
            store.write_audit(
                principal=principal,
                action=AuditAction.auth_failed,
                outcome=AuditOutcome.failure,
                target_type="permission",
                target_id=permission.value,
                trace_id=trace_id(),
                at=now(),
                metadata={"reason": "authorisation_denied"},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient permission",
            )
        return principal

    return _dependency
