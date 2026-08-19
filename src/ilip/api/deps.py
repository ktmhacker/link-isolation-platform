"""Authentication, per-endpoint authorisation, and the request's transaction.

This is where the identity rules meet the wire. A request arrives with a
credential; it leaves as a :class:`Principal` or it does not proceed.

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

**One connection per request, committed on the way out.** The route's writes and
the audit entry describing them share a transaction, because an audit record of
a change that rolled back is a false record. A *denied* request is the opposite
case: it has nothing to commit except the fact that it was denied, and letting
that roll back with the rest would silently drop the only evidence a probing
insider leaves. :meth:`Repositories.record_refusal` handles it on this same
connection — discard, append, commit — rather than opening a second one, which
deadlocks against the first on any database that serialises writers.

**The tenant comes from the credential, never from the request.** Exactly two
queries run before a tenant is known — the credential lookups in
:mod:`ilip.db.repositories` — and each returns the tenant that then binds the
:class:`Repositories` used for everything else (SR-API-03).
"""

from __future__ import annotations

import datetime as dt
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncConnection

from ilip.audit.chain import AuditAction
from ilip.core.config import Settings
from ilip.core.trace import current_trace_id
from ilip.db.repositories import Repositories, find_session_by_hash, find_token_by_key_id
from ilip.identity.rbac import Permission, Principal, PrincipalKind, principal_allows
from ilip.identity.sessions import SessionExpired, hash_session_id, resolve_session
from ilip.identity.tokens import InvalidToken, parse_token, verify_token

__all__ = [
    "SESSION_COOKIE",
    "Caller",
    "CallerDep",
    "ConnectionDep",
    "PrincipalDep",
    "ReposDep",
    "SettingsDep",
    "authenticated_caller",
    "now",
    "request_client_ip",
    "require",
    "storage",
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

_NO_DATABASE = HTTPException(
    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
    detail="storage is not available",
)


@dataclass(frozen=True, slots=True)
class Caller:
    """An authenticated principal and the tenant its credential belongs to."""

    principal: Principal
    tenant_id: str


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


def storage(conn: AsyncConnection | None) -> AsyncConnection:
    """The request's connection, or 503.

    Reached only once a credential has been presented. "Not configured" and
    "not answering" are the same 503 to a client; the distinction is on
    ``/readyz``, where an operator looks.
    """
    if conn is None:
        raise _NO_DATABASE
    return conn


async def db_connection(request: Request) -> AsyncIterator[AsyncConnection | None]:
    """The request's connection, in commit-as-you-go mode.

    Committed once the handler has returned, rolled back if anything raised.
    Explicit rather than ``engine.begin()`` because the refusal path
    (:meth:`Repositories.record_refusal`) has to commit mid-request, and a
    context manager that owns the transaction cannot allow that. A rollback here
    after such a commit finds nothing pending and is a no-op.

    Yields ``None`` rather than raising when no database is configured. A
    dependency that raised here would answer 503 to *every* request on an
    authenticated route — including one carrying no credential at all, which
    would report the health of the database to anyone who asked. The 401 has to
    come first, so the refusal is made where the credential is read.
    """
    engine = request.app.state.engine
    if engine is None:
        yield None
        return
    async with engine.connect() as conn:
        try:
            yield conn
        except BaseException:
            await conn.rollback()
            raise
        else:
            await conn.commit()


def now() -> dt.datetime:
    """The server clock, in one place so tests can pin it."""
    return dt.datetime.now(dt.UTC)


def trace_id() -> str:
    """The current request's trace id, or a marker if the middleware is absent."""
    return current_trace_id() or "no-trace"


#: Dependency aliases. `Annotated` rather than a `Depends(...)` default: the
#: default form evaluates the call at import time, which ruff flags (B008) and
#: which genuinely bites when the dependency is anything but a pure factory.
SettingsDep = Annotated[Settings, Depends(get_settings_dep)]
ConnectionDep = Annotated[AsyncConnection | None, Depends(db_connection)]


async def authenticated_caller(
    request: Request,
    conn: ConnectionDep,
    settings: SettingsDep,
) -> Caller:
    """Resolve the caller's credential into a :class:`Caller`.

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

    # No credential is 401 before storage is consulted. Answering 503 to an
    # anonymous caller would make every authenticated route a health probe for
    # the database.
    if not header and not cookie:
        raise _UNAUTHENTICATED

    verified = storage(conn)
    if header:
        return await _caller_from_bearer(header, conn=verified, settings=settings)
    return await _caller_from_session(cookie or "", conn=verified)


async def _caller_from_bearer(
    header: str, *, conn: AsyncConnection, settings: Settings
) -> Caller:
    scheme, _, presented = header.partition(" ")
    if scheme.lower() != "bearer" or not presented:
        raise _UNAUTHENTICATED

    try:
        parsed = parse_token(presented)
        found = await find_token_by_key_id(conn, parsed.key_id)
        if found is None:
            raise InvalidToken("token not recognised")
        verified = verify_token(
            presented,
            found.token,
            environment=settings.environment,
            now=now(),
            client_ip=request_client_ip(),
        )
    except InvalidToken:
        raise _UNAUTHENTICATED from None

    repos = Repositories(conn, tenant_id=found.tenant_id)
    await repos.touch_token(verified.token_id, at=now())

    return Caller(
        principal=Principal(
            subject_id=verified.subject_id,
            kind=PrincipalKind.machine_token,
            role=verified.role,
            scopes=verified.scopes,
            token_id=verified.token_id,
        ),
        tenant_id=found.tenant_id,
    )


def request_client_ip() -> str | None:
    """Placeholder for the source address.

    Returns ``None`` until M4 puts the reverse proxy in front of the API and
    establishes which forwarded header can be trusted. Returning a
    client-supplied address before then would let a caller satisfy their own
    token's IP allowlist by setting a header, which is worse than not checking.
    """
    return None


async def _caller_from_session(presented: str, *, conn: AsyncConnection) -> Caller:
    found = await find_session_by_hash(conn, hash_session_id(presented))
    if found is None:
        raise _UNAUTHENTICATED
    try:
        principal, touched = resolve_session(presented, found.session, now=now())
    except SessionExpired:
        raise _UNAUTHENTICATED from None

    repos = Repositories(conn, tenant_id=found.tenant_id)
    await repos.touch_session(touched.session_id_hash, at=touched.last_seen_at)
    return Caller(principal=principal, tenant_id=found.tenant_id)


CallerDep = Annotated[Caller, Depends(authenticated_caller)]


async def get_repositories(conn: ConnectionDep, caller: CallerDep) -> Repositories:
    """The data-access layer, bound to the tenant the *credential* named."""
    return Repositories(storage(conn), tenant_id=caller.tenant_id)


ReposDep = Annotated[Repositories, Depends(get_repositories)]


def require(permission: Permission) -> Callable[..., Awaitable[Caller]]:
    """Dependency factory: allow the request only if the caller holds ``permission``.

    Returns the caller so routes do not have to resolve it twice.
    """

    async def _dependency(conn: ConnectionDep, caller: CallerDep) -> Caller:
        if not principal_allows(caller.principal, permission):
            await Repositories(storage(conn), tenant_id=caller.tenant_id).record_refusal(
                principal=caller.principal,
                action=AuditAction.auth_failed,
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
        return caller

    return _dependency


async def get_principal(caller: CallerDep) -> Principal:
    """The principal alone, for routes that need no tenant-scoped storage."""
    return caller.principal


PrincipalDep = Annotated[Principal, Depends(get_principal)]
