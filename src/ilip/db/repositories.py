"""The single data-access layer — SR-API-02, SR-API-03.

Two requirements meet here and neither is satisfiable by convention.

**SR-API-03: tenant and identity isolation enforced in *one* layer.** Every
tenant-scoped read and write in the application goes through :class:`Repositories`,
which is constructed *with* a tenant and puts that tenant into the ``WHERE``
clause itself. A route cannot forget the filter, because a route never writes a
predicate. The tenant is not a parameter of the query methods either — a
parameter is something a caller can pass the wrong value for, and "pass the
tenant you were given" is exactly the instruction that gets followed correctly
nineteen times and incorrectly once.

Exactly two queries run before a tenant is known, and they are the credential
lookups: :func:`find_token_by_key_id` and :func:`find_session_by_hash`. They have
to be tenant-agnostic — establishing the tenant is what they are *for* — so they
are module-level functions with names that say so, rather than methods that look
like the others. Each returns the tenant it found, which is what binds the
:class:`Repositories` used for the rest of the request.

**SR-API-02: no string-built SQL.** Every statement here is a SQLAlchemy Core
construct with bound parameters. There is no f-string, no ``%`` formatting and no
concatenation anywhere in this module, and ``scripts/check_sql.py`` fails the
build if one appears. The two ``text()`` calls are fixed literals taking bound
arguments.

**Timestamps come back as UTC-aware.** SQLite has no timezone type and returns
naive values; Postgres returns aware ones. :func:`_utc` normalises on read so the
domain layer — which raises on a naive timestamp, deliberately — never has to
care which database it is talking to.
"""

from __future__ import annotations

import datetime as dt
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import RowMapping, and_, delete, func, insert, select, text, update
from sqlalchemy.ext.asyncio import AsyncConnection

from ilip.audit.chain import (
    ActorType,
    AuditAction,
    AuditEvent,
    AuditOutcome,
    append_event,
    head_checkpoint,
)
from ilip.core.config import Environment
from ilip.db import tables
from ilip.identity.device_sessions import DeviceSession, LogonType
from ilip.identity.devices import (
    Device,
    DeviceIdentifiers,
    DeviceStatus,
    EnrollmentCredential,
    EnrollmentCredentialKind,
)
from ilip.identity.rbac import Permission, Principal, PrincipalKind, Role
from ilip.identity.sessions import Session
from ilip.identity.tokens import MachineToken
from ilip.intake.submissions import (
    IdempotencyRecord,
    Submission,
    SubmissionSource,
    SubmissionStatus,
)

__all__ = [
    "Repositories",
    "SessionLookup",
    "TokenLookup",
    "find_session_by_hash",
    "find_token_by_key_id",
]

#: Namespace for the Postgres advisory lock that serialises audit appends. An
#: arbitrary constant; it only has to be distinct from every other advisory lock
#: this application takes, and it is the only one.
_AUDIT_LOCK_NAMESPACE: Final[int] = 0x1109


# ---- Row helpers ------------------------------------------------------------------


def _utc(value: Any) -> dt.datetime:
    """A timezone-aware UTC datetime, whatever the driver handed back."""
    assert isinstance(value, dt.datetime)
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.UTC)
    return value.astimezone(dt.UTC)


def _opt_utc(value: Any) -> dt.datetime | None:
    return None if value is None else _utc(value)


def _str(value: Any) -> str:
    return str(value)


def _opt_str(value: Any) -> str | None:
    return None if value is None else str(value)


def _str_tuple(value: Any) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(str(item) for item in value)


# ---- The two pre-tenant credential lookups ----------------------------------------


@dataclass(frozen=True, slots=True)
class TokenLookup:
    """A stored machine token and the tenant it belongs to."""

    token: MachineToken
    tenant_id: str


@dataclass(frozen=True, slots=True)
class SessionLookup:
    """A stored session and the tenant it belongs to."""

    session: Session
    tenant_id: str


async def find_token_by_key_id(conn: AsyncConnection, key_id: str) -> TokenLookup | None:
    """Look a machine token up by its non-secret lookup half.

    Tenant-agnostic by necessity: the token is what establishes the tenant. It
    returns the stored record only — verification (secret, environment, expiry,
    revocation, IP allowlist) is :func:`ilip.identity.tokens.verify_token`'s job,
    and keeping that here would put an authentication decision in the data layer.
    """
    statement = select(tables.api_token).where(tables.api_token.c.key_id == key_id)
    row = (await conn.execute(statement)).mappings().first()
    if row is None:
        return None
    return TokenLookup(token=_row_to_token(row), tenant_id=_str(row["tenant_id"]))


async def find_session_by_hash(
    conn: AsyncConnection, session_id_hash: str
) -> SessionLookup | None:
    """Look a session up by the hash of its identifier. See :func:`find_token_by_key_id`."""
    statement = select(tables.user_session).where(
        tables.user_session.c.session_id_hash == session_id_hash
    )
    row = (await conn.execute(statement)).mappings().first()
    if row is None:
        return None
    return SessionLookup(session=_row_to_session(row), tenant_id=_str(row["tenant_id"]))


# ---- The tenant-bound layer -------------------------------------------------------


class Repositories:
    """Every tenant-scoped query in the application.

    Bound to one connection — and therefore one transaction — and one tenant.
    Constructing it is the only place a tenant id is chosen; after that the
    filter is structural.
    """

    def __init__(self, conn: AsyncConnection, *, tenant_id: str) -> None:
        self._conn = conn
        self._tenant_id = tenant_id

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    def _scoped(self, table: Any, *conditions: Any) -> Any:
        """``WHERE tenant_id = :tenant AND ...`` — the one place the filter lives."""
        return and_(table.c.tenant_id == self._tenant_id, *conditions)

    # ---- Devices ------------------------------------------------------------------

    async def get_device(self, device_id: str) -> Device | None:
        statement = select(tables.device).where(
            self._scoped(tables.device, tables.device.c.device_id == device_id)
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_device(row)

    async def get_device_by_fingerprint(self, fingerprint: str) -> Device | None:
        statement = select(tables.device).where(
            self._scoped(tables.device, tables.device.c.pubkey_fingerprint == fingerprint)
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_device(row)

    async def resolve_device(self, identifiers: DeviceIdentifiers) -> Device | None:
        """Ordered resolution: enrollment id, then machine SID, then hardware UUID.

        The order is by forgeability, and it is enforced by *querying* in that
        order rather than by ranking results — a single query with three ORed
        predicates would let a spoofed hardware UUID match a row that a genuine
        enrollment id would have resolved differently. Hostname is never
        consulted; see :mod:`ilip.identity.devices`.
        """
        column_values = (
            (tables.device.c.enrollment_id, identifiers.enrollment_id),
            (tables.device.c.machine_sid, identifiers.machine_sid),
            (tables.device.c.hardware_uuid, identifiers.hardware_uuid),
        )
        for column, value in column_values:
            if not value:
                continue
            statement = select(tables.device).where(
                self._scoped(tables.device, column == value)
            )
            row = (await self._conn.execute(statement)).mappings().first()
            if row is not None:
                return _row_to_device(row)
        return None

    async def insert_device(self, device: Device) -> None:
        await self._conn.execute(
            insert(tables.device).values(
                device_id=device.device_id,
                tenant_id=self._tenant_id,
                enrollment_id=device.identifiers.enrollment_id,
                machine_sid=device.identifiers.machine_sid,
                hardware_uuid=device.identifiers.hardware_uuid,
                serial=device.identifiers.serial,
                asset_tag=device.identifiers.asset_tag,
                hostname=device.identifiers.hostname,
                os_build=device.identifiers.os_build,
                pubkey_fingerprint=device.pubkey_fingerprint,
                enrolled_at=device.enrolled_at,
                status=device.status.value,
                retired_at=device.retired_at,
            )
        )

    async def set_device_status(
        self, device_id: str, status: DeviceStatus, *, retired_at: dt.datetime | None = None
    ) -> None:
        await self._conn.execute(
            update(tables.device)
            .where(self._scoped(tables.device, tables.device.c.device_id == device_id))
            .values(status=status.value, retired_at=retired_at)
        )

    async def rename_device(self, device_id: str, hostname: str) -> None:
        """Record a new hostname. Identity columns are untouched — that is the
        entire content of the requirement (SR-ATTR-02)."""
        await self._conn.execute(
            update(tables.device)
            .where(self._scoped(tables.device, tables.device.c.device_id == device_id))
            .values(hostname=hostname)
        )

    # ---- Enrollment credentials ---------------------------------------------------

    async def get_enrollment_credential(
        self, credential_id: str
    ) -> EnrollmentCredential | None:
        statement = select(tables.enrollment_credential).where(
            self._scoped(
                tables.enrollment_credential,
                tables.enrollment_credential.c.credential_id == credential_id,
            )
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_credential(row)

    async def insert_enrollment_credential(self, credential: EnrollmentCredential) -> None:
        await self._conn.execute(
            insert(tables.enrollment_credential).values(
                credential_id=credential.credential_id,
                tenant_id=self._tenant_id,
                kind=credential.kind.value,
                issued_by=credential.issued_by,
                issued_at=credential.issued_at,
                expires_at=credential.expires_at,
                consumed_at=credential.consumed_at,
                secret_hash=credential.secret_hash,
            )
        )

    async def consume_enrollment_credential(
        self, credential_id: str, *, at: dt.datetime
    ) -> bool:
        """Mark a credential spent. Returns False if it was already spent.

        Single-use is enforced by the ``consumed_at IS NULL`` predicate rather
        than by the caller having checked first: two enrollments racing on the
        same credential both pass a prior check, and only one can win an
        UPDATE whose WHERE clause names the state it expects.
        """
        result = await self._conn.execute(
            update(tables.enrollment_credential)
            .where(
                self._scoped(
                    tables.enrollment_credential,
                    tables.enrollment_credential.c.credential_id == credential_id,
                    tables.enrollment_credential.c.consumed_at.is_(None),
                )
            )
            .values(consumed_at=at)
        )
        return bool(result.rowcount)

    # ---- The device-usage timeline ------------------------------------------------

    async def insert_device_session(self, session: DeviceSession) -> None:
        await self._conn.execute(
            insert(tables.device_session).values(
                session_id=session.session_id,
                tenant_id=self._tenant_id,
                device_id=session.device_id,
                identity_id=session.identity_id,
                logon_session_id=session.logon_session_id,
                logon_type=session.logon_type.value,
                started_at=session.started_at,
                ended_at=session.ended_at,
            )
        )

    async def close_device_session(self, session_id: str, *, at: dt.datetime) -> None:
        """Close an open interval. ``ended_at IS NULL`` in the predicate keeps a
        closed interval closed — they are never rewritten (SR-ATTR-03)."""
        await self._conn.execute(
            update(tables.device_session)
            .where(
                self._scoped(
                    tables.device_session,
                    tables.device_session.c.session_id == session_id,
                    tables.device_session.c.ended_at.is_(None),
                )
            )
            .values(ended_at=at)
        )

    async def find_open_device_session(
        self, device_id: str, logon_session_id: str
    ) -> DeviceSession | None:
        """The still-open interval for this logon on this device.

        ``ended_at IS NULL`` rather than "the most recent": a logon session id is
        reused by the OS after a reboot, and matching a closed interval would
        attribute today's click to last week's user.
        """
        statement = (
            select(tables.device_session)
            .where(
                self._scoped(
                    tables.device_session,
                    tables.device_session.c.device_id == device_id,
                    tables.device_session.c.logon_session_id == logon_session_id,
                    tables.device_session.c.ended_at.is_(None),
                )
            )
            .order_by(tables.device_session.c.started_at.desc())
            .limit(1)
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_device_session(row)

    async def device_sessions_for(self, device_id: str) -> list[DeviceSession]:
        statement = (
            select(tables.device_session)
            .where(
                self._scoped(
                    tables.device_session, tables.device_session.c.device_id == device_id
                )
            )
            .order_by(tables.device_session.c.started_at)
        )
        rows = (await self._conn.execute(statement)).mappings().all()
        return [_row_to_device_session(row) for row in rows]

    # ---- Machine tokens -----------------------------------------------------------

    async def insert_token(self, token: MachineToken) -> None:
        await self._conn.execute(
            insert(tables.api_token).values(
                token_id=token.token_id,
                tenant_id=self._tenant_id,
                environment=token.environment.value,
                key_id=token.key_id,
                secret_hash=token.secret_hash,
                role=token.role.value,
                scopes=sorted(scope.value for scope in token.scopes),
                subject_id=token.subject_id,
                issued_by=token.issued_by,
                issued_at=token.issued_at,
                expires_at=token.expires_at,
                revoked_at=token.revoked_at,
                ip_allowlist=list(token.ip_allowlist),
            )
        )

    async def list_tokens(self) -> list[MachineToken]:
        statement = (
            select(tables.api_token)
            .where(self._scoped(tables.api_token))
            .order_by(tables.api_token.c.issued_at)
        )
        rows = (await self._conn.execute(statement)).mappings().all()
        return [_row_to_token(row) for row in rows]

    async def revoke_token(self, token_id: str, *, at: dt.datetime) -> bool:
        result = await self._conn.execute(
            update(tables.api_token)
            .where(
                self._scoped(
                    tables.api_token,
                    tables.api_token.c.token_id == token_id,
                    tables.api_token.c.revoked_at.is_(None),
                )
            )
            .values(revoked_at=at)
        )
        return bool(result.rowcount)

    async def touch_token(self, token_id: str, *, at: dt.datetime) -> None:
        await self._conn.execute(
            update(tables.api_token)
            .where(self._scoped(tables.api_token, tables.api_token.c.token_id == token_id))
            .values(last_used_at=at)
        )

    # ---- Sessions -----------------------------------------------------------------

    async def insert_session(self, session: Session) -> None:
        await self._conn.execute(
            insert(tables.user_session).values(
                session_id_hash=session.session_id_hash,
                tenant_id=self._tenant_id,
                subject_id=session.subject_id,
                role=session.role.value,
                kind=session.kind.value,
                created_at=session.created_at,
                last_seen_at=session.last_seen_at,
                device_id=session.device_id,
                logon_session_id=session.logon_session_id,
                revoked_at=session.revoked_at,
            )
        )

    async def touch_session(self, session_id_hash: str, *, at: dt.datetime) -> None:
        """Slide the idle window. ``created_at`` is never touched, which is what
        makes the absolute timeout absolute (SR-ID-06)."""
        await self._conn.execute(
            update(tables.user_session)
            .where(
                self._scoped(
                    tables.user_session,
                    tables.user_session.c.session_id_hash == session_id_hash,
                )
            )
            .values(last_seen_at=at)
        )

    async def revoke_sessions_for_subject(self, subject_id: str, *, at: dt.datetime) -> int:
        result = await self._conn.execute(
            update(tables.user_session)
            .where(
                self._scoped(
                    tables.user_session,
                    tables.user_session.c.subject_id == subject_id,
                    tables.user_session.c.revoked_at.is_(None),
                )
            )
            .values(revoked_at=at)
        )
        return int(result.rowcount or 0)

    # ---- Submissions --------------------------------------------------------------

    async def insert_submission(self, submission: Submission) -> None:
        await self._conn.execute(
            insert(tables.submission).values(
                submission_id=submission.submission_id,
                tenant_id=self._tenant_id,
                identity_id=submission.identity_id,
                device_id=submission.device_id,
                device_session_id=submission.device_session_id,
                trace_id=submission.trace_id,
                client_trace_id=submission.client_trace_id,
                url_raw=submission.url_raw,
                url_canonical=submission.url_canonical,
                url_sha256=submission.url_sha256,
                source=submission.source.value,
                status=submission.status.value,
                created_at=submission.created_at,
                dedup_of=submission.dedup_of,
            )
        )

    async def get_submission(self, submission_id: str) -> Submission | None:
        statement = select(tables.submission).where(
            self._scoped(tables.submission, tables.submission.c.submission_id == submission_id)
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_submission(row)

    async def find_dedup_candidate(
        self, url_sha256: str, *, not_before: dt.datetime
    ) -> Submission | None:
        """The most recent detonated submission of this URL inside the window.

        ``dedup_of IS NULL`` matters: a chain of submissions each pointing at the
        one before would make the eventual verdict several hops from the row
        that carries it, and one broken link would orphan all of them. Every
        duplicate points at the original.
        """
        statement = (
            select(tables.submission)
            .where(
                self._scoped(
                    tables.submission,
                    tables.submission.c.url_sha256 == url_sha256,
                    tables.submission.c.created_at >= not_before,
                    tables.submission.c.dedup_of.is_(None),
                )
            )
            .order_by(tables.submission.c.created_at.desc())
            .limit(1)
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_submission(row)

    async def recent_submissions_for_identity(
        self, identity_id: str, *, limit: int = 50
    ) -> list[Submission]:
        statement = (
            select(tables.submission)
            .where(
                self._scoped(tables.submission, tables.submission.c.identity_id == identity_id)
            )
            .order_by(tables.submission.c.created_at.desc())
            .limit(limit)
        )
        rows = (await self._conn.execute(statement)).mappings().all()
        return [_row_to_submission(row) for row in rows]

    # ---- Idempotency --------------------------------------------------------------

    async def get_idempotency_record(
        self, subject_id: str, key: str
    ) -> IdempotencyRecord | None:
        statement = select(tables.idempotency_key).where(
            self._scoped(
                tables.idempotency_key,
                tables.idempotency_key.c.subject_id == subject_id,
                tables.idempotency_key.c.idempotency_key == key,
            )
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_idempotency(row)

    async def insert_idempotency_record(self, record: IdempotencyRecord) -> None:
        await self._conn.execute(
            insert(tables.idempotency_key).values(
                tenant_id=self._tenant_id,
                subject_id=record.subject_id,
                idempotency_key=record.key,
                request_sha256=record.request_sha256,
                submission_id=record.submission_id,
                created_at=record.created_at,
                expires_at=record.expires_at,
            )
        )

    async def purge_expired_idempotency_records(self, *, now: dt.datetime) -> int:
        """Retention for the key table.

        The application's DB role holds no DELETE (see
        ``deploy/sql/002_core_schema.sql``), so this runs as an operator task.
        It is here rather than in a script because the predicate is part of the
        data layer's contract, and a cleanup job writing its own SQL against
        these tables is exactly the second access path SR-API-03 forbids.
        """
        result = await self._conn.execute(
            delete(tables.idempotency_key).where(
                self._scoped(tables.idempotency_key, tables.idempotency_key.c.expires_at < now)
            )
        )
        return int(result.rowcount or 0)

    # ---- Allowlist ----------------------------------------------------------------

    async def insert_allowlist_proposal(
        self,
        *,
        proposal_id: str,
        entry_type: str,
        value: str,
        reason: str,
        proposed_by: str,
        at: dt.datetime,
    ) -> None:
        await self._conn.execute(
            insert(tables.allowlist_proposal).values(
                proposal_id=proposal_id,
                tenant_id=self._tenant_id,
                entry_type=entry_type,
                value=value,
                reason=reason,
                proposed_by=proposed_by,
                created_at=at,
                status="pending",
            )
        )

    async def list_allowlist_proposals(self) -> list[Mapping[str, Any]]:
        statement = (
            select(tables.allowlist_proposal)
            .where(self._scoped(tables.allowlist_proposal))
            .order_by(tables.allowlist_proposal.c.created_at)
        )
        return [dict(row) for row in (await self._conn.execute(statement)).mappings().all()]

    async def insert_allowlist_entry(
        self,
        *,
        entry_id: str,
        entry_type: str,
        value: str,
        reason: str,
        created_by: str,
        at: dt.datetime,
    ) -> None:
        await self._conn.execute(
            insert(tables.allowlist_entry).values(
                entry_id=entry_id,
                tenant_id=self._tenant_id,
                entry_type=entry_type,
                value=value,
                reason=reason,
                created_by=created_by,
                created_at=at,
            )
        )

    async def list_allowlist_entries(self) -> list[Mapping[str, Any]]:
        statement = (
            select(tables.allowlist_entry)
            .where(self._scoped(tables.allowlist_entry))
            .order_by(tables.allowlist_entry.c.created_at)
        )
        return [dict(row) for row in (await self._conn.execute(statement)).mappings().all()]

    # ---- Audit --------------------------------------------------------------------

    async def append_audit(
        self,
        *,
        principal: Principal | None,
        action: AuditAction,
        target_type: str,
        target_id: str,
        trace_id: str,
        at: dt.datetime,
        outcome: AuditOutcome = AuditOutcome.success,
        metadata: Mapping[str, str] | None = None,
    ) -> AuditEvent:
        """Append one entry to the hash chain.

        **Serialised, because a hash chain has one head.** Two concurrent
        appends that both read sequence 41 would both write sequence 42 with the
        same ``prev_hash``, forking the chain — and a fork is indistinguishable
        from a deletion when it is later verified. On Postgres the transaction
        takes an advisory lock, so the second append waits for the first to
        commit. The primary key on ``seq`` and the unique constraint on
        ``entry_hash`` are the backstop: if the lock is ever absent, the race
        fails loudly on a constraint instead of quietly producing a broken log.

        An unauthenticated caller still produces an entry, with actor ``system``
        and the anonymous id — a rejected authentication is one of the events
        SR-AUD-01 exists to capture.
        """
        await self._lock_audit_chain()

        if principal is None:
            actor_type = ActorType.system
            actor_id = "anonymous"
            device_id: str | None = None
            logon_session_id: str | None = None
        else:
            actor_type = ActorType.machine if principal.is_machine else ActorType.user
            actor_id = principal.subject_id
            device_id = principal.device_id
            logon_session_id = principal.logon_session_id

        event = append_event(
            previous=await self._audit_head_event(),
            tenant_id=self._tenant_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            outcome=outcome,
            target_type=target_type,
            target_id=target_id,
            trace_id=trace_id,
            at=at,
            device_id=device_id,
            logon_session_id=logon_session_id,
            metadata=dict(metadata or {}),
        )
        await self._conn.execute(
            insert(tables.audit_event).values(
                seq=event.seq,
                tenant_id=event.tenant_id,
                actor_type=event.actor_type.value,
                actor_id=event.actor_id,
                action=event.action.value,
                outcome=event.outcome.value,
                target_type=event.target_type,
                target_id=event.target_id,
                trace_id=event.trace_id,
                device_id=event.device_id,
                logon_session_id=event.logon_session_id,
                at=event.at,
                metadata=dict(event.metadata),
                prev_hash=event.prev_hash,
                entry_hash=event.entry_hash,
            )
        )
        return event

    async def record_refusal(
        self,
        *,
        principal: Principal | None,
        action: AuditAction,
        target_type: str,
        target_id: str,
        trace_id: str,
        at: dt.datetime,
        metadata: Mapping[str, str] | None = None,
    ) -> None:
        """Discard the request's pending work, then record that it was refused.

        A refusal is the one case where the audit entry must outlive the
        transaction that produced it. The request is about to raise; its
        transaction will roll back; and the entry describing *why* is precisely
        the record a probing insider would otherwise leave nothing of.

        Done on this connection rather than a second one. Opening another
        connection while this one holds a transaction is a deadlock against the
        database's own write lock — which is exactly what it did on the first
        attempt, and what a nested-connection design would do again under load
        against Postgres by exhausting the pool.

        The order is rollback, append, commit. Anything the request had written
        before being refused is discarded, so nothing half-done is committed
        alongside the refusal. One consequence is deliberate: the session touch
        performed during authentication goes with it, so a refused request does
        not slide the caller's idle timeout. Activity the platform declined to
        perform is not activity that should keep a credential alive.
        """
        await self._conn.rollback()
        await self.append_audit(
            principal=principal,
            action=action,
            outcome=AuditOutcome.failure,
            target_type=target_type,
            target_id=target_id,
            trace_id=trace_id,
            at=at,
            metadata=metadata,
        )
        await self._conn.commit()

    async def audit_events(self, *, limit: int | None = None) -> list[AuditEvent]:
        """The chain in sequence order.

        Ascending, and without a ``limit`` by default, because the caller is
        usually :func:`ilip.audit.chain.verify_chain`, which needs the chain from
        sequence 0 — a verification run over the tail alone would report a break
        at index 0 on a perfectly intact log.
        """
        statement = (
            select(tables.audit_event)
            .where(self._scoped(tables.audit_event))
            .order_by(tables.audit_event.c.seq)
        )
        if limit is not None:
            statement = statement.limit(limit)
        rows = (await self._conn.execute(statement)).mappings().all()
        return [_row_to_audit_event(row) for row in rows]

    async def recent_audit_events(self, *, limit: int) -> list[AuditEvent]:
        """The newest ``limit`` entries, returned oldest-first."""
        statement = (
            select(tables.audit_event)
            .where(self._scoped(tables.audit_event))
            .order_by(tables.audit_event.c.seq.desc())
            .limit(limit)
        )
        rows = (await self._conn.execute(statement)).mappings().all()
        return [_row_to_audit_event(row) for row in reversed(rows)]

    async def audit_count(self) -> int:
        statement = (
            select(func.count())
            .select_from(tables.audit_event)
            .where(self._scoped(tables.audit_event))
        )
        return int((await self._conn.execute(statement)).scalar_one())

    async def audit_head(self) -> str:
        head = await self._audit_head_event()
        return head_checkpoint([head] if head is not None else [])

    async def _audit_head_event(self) -> AuditEvent | None:
        statement = (
            select(tables.audit_event)
            .where(self._scoped(tables.audit_event))
            .order_by(tables.audit_event.c.seq.desc())
            .limit(1)
        )
        row = (await self._conn.execute(statement)).mappings().first()
        return None if row is None else _row_to_audit_event(row)

    async def _lock_audit_chain(self) -> None:
        """Serialise appends for the duration of this transaction.

        SQLite takes a write lock on the whole database and admits one writer
        anyway, so there is nothing to add there. The advisory lock is released
        by the commit or rollback — never held past the request.
        """
        if self._conn.dialect.name != "postgresql":
            return
        key = zlib.crc32(self._tenant_id.encode("utf-8")) | (_AUDIT_LOCK_NAMESPACE << 32)
        await self._conn.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": key}
        )


# ---- Row mappers ------------------------------------------------------------------


def _row_to_device(row: RowMapping) -> Device:
    return Device(
        device_id=_str(row["device_id"]),
        tenant_id=_str(row["tenant_id"]),
        identifiers=DeviceIdentifiers(
            enrollment_id=_opt_str(row["enrollment_id"]),
            machine_sid=_opt_str(row["machine_sid"]),
            hardware_uuid=_opt_str(row["hardware_uuid"]),
            serial=_opt_str(row["serial"]),
            asset_tag=_opt_str(row["asset_tag"]),
            hostname=_opt_str(row["hostname"]),
            os_build=_opt_str(row["os_build"]),
        ),
        pubkey_fingerprint=_str(row["pubkey_fingerprint"]),
        enrolled_at=_utc(row["enrolled_at"]),
        status=DeviceStatus(_str(row["status"])),
        retired_at=_opt_utc(row["retired_at"]),
    )


def _row_to_credential(row: RowMapping) -> EnrollmentCredential:
    return EnrollmentCredential(
        credential_id=_str(row["credential_id"]),
        kind=EnrollmentCredentialKind(_str(row["kind"])),
        tenant_id=_str(row["tenant_id"]),
        issued_by=_str(row["issued_by"]),
        issued_at=_utc(row["issued_at"]),
        expires_at=_utc(row["expires_at"]),
        consumed_at=_opt_utc(row["consumed_at"]),
        secret_hash=_str(row["secret_hash"]),
    )


def _row_to_device_session(row: RowMapping) -> DeviceSession:
    return DeviceSession(
        session_id=_str(row["session_id"]),
        device_id=_str(row["device_id"]),
        identity_id=_str(row["identity_id"]),
        logon_session_id=_str(row["logon_session_id"]),
        logon_type=LogonType(_str(row["logon_type"])),
        started_at=_utc(row["started_at"]),
        ended_at=_opt_utc(row["ended_at"]),
    )


def _row_to_token(row: RowMapping) -> MachineToken:
    return MachineToken(
        token_id=_str(row["token_id"]),
        environment=Environment(_str(row["environment"])),
        key_id=_str(row["key_id"]),
        secret_hash=_str(row["secret_hash"]),
        role=Role(_str(row["role"])),
        scopes=frozenset(Permission(value) for value in _str_tuple(row["scopes"])),
        subject_id=_str(row["subject_id"]),
        issued_by=_str(row["issued_by"]),
        issued_at=_utc(row["issued_at"]),
        expires_at=_utc(row["expires_at"]),
        revoked_at=_opt_utc(row["revoked_at"]),
        ip_allowlist=_str_tuple(row["ip_allowlist"]),
    )


def _row_to_session(row: RowMapping) -> Session:
    return Session(
        session_id_hash=_str(row["session_id_hash"]),
        subject_id=_str(row["subject_id"]),
        role=Role(_str(row["role"])),
        kind=PrincipalKind(_str(row["kind"])),
        created_at=_utc(row["created_at"]),
        last_seen_at=_utc(row["last_seen_at"]),
        device_id=_opt_str(row["device_id"]),
        logon_session_id=_opt_str(row["logon_session_id"]),
        revoked_at=_opt_utc(row["revoked_at"]),
    )


def _row_to_submission(row: RowMapping) -> Submission:
    return Submission(
        submission_id=_str(row["submission_id"]),
        tenant_id=_str(row["tenant_id"]),
        identity_id=_str(row["identity_id"]),
        trace_id=_str(row["trace_id"]),
        url_raw=_str(row["url_raw"]),
        url_canonical=_str(row["url_canonical"]),
        url_sha256=_str(row["url_sha256"]),
        source=SubmissionSource(_str(row["source"])),
        status=SubmissionStatus(_str(row["status"])),
        created_at=_utc(row["created_at"]),
        device_id=_opt_str(row["device_id"]),
        device_session_id=_opt_str(row["device_session_id"]),
        client_trace_id=_opt_str(row["client_trace_id"]),
        dedup_of=_opt_str(row["dedup_of"]),
    )


def _row_to_idempotency(row: RowMapping) -> IdempotencyRecord:
    return IdempotencyRecord(
        tenant_id=_str(row["tenant_id"]),
        subject_id=_str(row["subject_id"]),
        key=_str(row["idempotency_key"]),
        request_sha256=_str(row["request_sha256"]),
        submission_id=_str(row["submission_id"]),
        created_at=_utc(row["created_at"]),
        expires_at=_utc(row["expires_at"]),
    )


def _row_to_audit_event(row: RowMapping) -> AuditEvent:
    raw_metadata = row["metadata"] or {}
    return AuditEvent(
        seq=int(row["seq"]),
        tenant_id=_str(row["tenant_id"]),
        actor_type=ActorType(_str(row["actor_type"])),
        actor_id=_str(row["actor_id"]),
        action=AuditAction(_str(row["action"])),
        outcome=AuditOutcome(_str(row["outcome"])),
        target_type=_str(row["target_type"]),
        target_id=_str(row["target_id"]),
        trace_id=_str(row["trace_id"]),
        at=_utc(row["at"]),
        prev_hash=_str(row["prev_hash"]),
        entry_hash=_str(row["entry_hash"]),
        device_id=_opt_str(row["device_id"]),
        logon_session_id=_opt_str(row["logon_session_id"]),
        metadata={str(key): str(value) for key, value in raw_metadata.items()},
    )
