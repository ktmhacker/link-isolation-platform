"""Server-side sessions with idle and absolute timeouts — SR-ID-06.

Three rules, and the third is the one that is usually missed:

1. **Idle timeout** — a session unused for longer than the idle window is dead.
2. **Absolute timeout** — a session older than the absolute window is dead *no
   matter how actively it has been used*. Without it, an attacker holding a
   stolen session identifier keeps it alive indefinitely simply by using it,
   which makes the idle timeout a formality.
3. **Logout invalidates server-side.** The record is marked revoked in storage.
   Deleting the client's cookie only asks the client to forget a credential it
   has already been given, and an attacker who copied it never agreed to that.

Sessions are values, not mutable objects: every state change returns a new
record. The old one is evidence of what was true, which the audit chain in stage
3 depends on.

The session identifier is never stored in its presented form. It is hashed, for
the same reason machine tokens are — a leaked sessions table would otherwise be
a box of live credentials.
"""

from __future__ import annotations

import datetime as dt
import enum
import hashlib
import hmac
import secrets
from dataclasses import dataclass, replace
from typing import Final

from ilip.identity.rbac import Principal, PrincipalKind, Role

__all__ = [
    "ABSOLUTE_TIMEOUT",
    "IDLE_TIMEOUT",
    "Session",
    "SessionExpired",
    "SessionState",
    "hash_session_id",
    "issue_session",
    "resolve_session",
    "revoke_session",
    "touch_session",
]

#: Defaults. Chosen so that a workstation left unlocked over lunch is dead, and
#: a session cannot outlive a working day however busy it is.
IDLE_TIMEOUT: Final[dt.timedelta] = dt.timedelta(minutes=30)
ABSOLUTE_TIMEOUT: Final[dt.timedelta] = dt.timedelta(hours=8)

_SESSION_ID_BYTES = 32


class SessionState(enum.StrEnum):
    """Why a session is not usable. Recorded on the audit entry, never returned."""

    active = "active"
    idle_expired = "idle_expired"
    absolute_expired = "absolute_expired"
    revoked = "revoked"


class SessionExpired(Exception):
    """A session was rejected. Carries the reason for audit, not for the client."""

    def __init__(self, state: SessionState) -> None:
        super().__init__(f"session is {state.value}")
        self.state = state


@dataclass(frozen=True, slots=True)
class Session:
    """The stored half of a session. Holds a hash, never the presented value."""

    session_id_hash: str
    subject_id: str
    role: Role
    kind: PrincipalKind
    created_at: dt.datetime
    last_seen_at: dt.datetime
    device_id: str | None = None
    logon_session_id: str | None = None
    revoked_at: dt.datetime | None = None

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def state_at(
        self,
        now: dt.datetime,
        *,
        idle_timeout: dt.timedelta = IDLE_TIMEOUT,
        absolute_timeout: dt.timedelta = ABSOLUTE_TIMEOUT,
    ) -> SessionState:
        """Classify the session at a point in time.

        Revocation is checked first: a session that was logged out must not be
        reported as merely "expired", because the two have different meanings in
        an investigation.
        """
        if self.is_revoked:
            return SessionState.revoked
        if now - self.created_at >= absolute_timeout:
            return SessionState.absolute_expired
        if now - self.last_seen_at >= idle_timeout:
            return SessionState.idle_expired
        return SessionState.active


def hash_session_id(session_id: str) -> str:
    """Hash a session identifier for storage.

    SHA-256 rather than a slow KDF, for the same reason as machine tokens: the
    identifier is 256 bits from :mod:`secrets`, so there is nothing to guess.
    """
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def issue_session(
    *,
    subject_id: str,
    role: Role,
    kind: PrincipalKind,
    now: dt.datetime,
    device_id: str | None = None,
    logon_session_id: str | None = None,
) -> tuple[str, Session]:
    """Start a session. Returns (identifier to hand the client, record to store).

    The plaintext identifier is returned exactly once and is never recoverable
    from the record.
    """
    if now.tzinfo is None:
        raise ValueError("session timestamps must be timezone-aware")
    if kind is PrincipalKind.machine_token:
        # Machine identities authenticate per request with a token that is
        # already revocable and expiring. Giving them a session would add a
        # second, longer-lived credential that revoking the token would not kill.
        raise ValueError("machine identities do not get sessions; they present a token")

    session_id = secrets.token_urlsafe(_SESSION_ID_BYTES)
    record = Session(
        session_id_hash=hash_session_id(session_id),
        subject_id=subject_id,
        role=role,
        kind=kind,
        created_at=now,
        last_seen_at=now,
        device_id=device_id,
        logon_session_id=logon_session_id,
    )
    return session_id, record


def touch_session(session: Session, *, now: dt.datetime) -> Session:
    """Record activity, sliding the idle window but never the absolute one."""
    return replace(session, last_seen_at=now)


def revoke_session(session: Session, *, now: dt.datetime) -> Session:
    """Log out, server-side (SR-ID-06). Idempotent."""
    if session.is_revoked:
        return session
    return replace(session, revoked_at=now)


def resolve_session(
    presented_id: str,
    session: Session,
    *,
    now: dt.datetime,
    idle_timeout: dt.timedelta = IDLE_TIMEOUT,
    absolute_timeout: dt.timedelta = ABSOLUTE_TIMEOUT,
) -> tuple[Principal, Session]:
    """Turn a presented session identifier into a :class:`Principal`.

    Returns the principal and the *touched* record to persist. Raises
    :class:`SessionExpired` if the session is revoked or past either timeout.

    The identifier is compared in constant time against the stored hash. The
    role comes from the stored record and never from the request — the same
    SR-ID-07 property the RBAC layer relies on.
    """
    if not hmac.compare_digest(hash_session_id(presented_id), session.session_id_hash):
        raise SessionExpired(SessionState.revoked)

    state = session.state_at(now, idle_timeout=idle_timeout, absolute_timeout=absolute_timeout)
    if state is not SessionState.active:
        raise SessionExpired(state)

    principal = Principal(
        subject_id=session.subject_id,
        kind=session.kind,
        role=session.role,
        device_id=session.device_id,
        logon_session_id=session.logon_session_id,
    )
    return principal, touch_session(session, now=now)
