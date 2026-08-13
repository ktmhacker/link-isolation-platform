"""Hash-chained, append-only audit log — SR-AUD-01, SR-AUD-02, SR-AUD-04.

The threat this answers is repudiation (§7, threat **R**): a user denying they
submitted a URL, an analyst denying they approved an indicator. An audit log only
answers it if altering it after the fact is detectable — otherwise "the log says
so" is met with "then the log was changed", and the log settles nothing.

**The chain.** Each entry's hash covers its own content *and* the previous
entry's hash. Changing entry 40 changes its hash, which breaks entry 41's
``prev_hash``, and so on to the head. An attacker who edits one row must rewrite
every row after it, and :func:`verify_chain` names the first index that fails.

**Canonical encoding is the security boundary, not a detail.** Fields are
length-prefixed before hashing rather than joined with a separator. With a
separator, ``actor_id="alice|submit"`` and ``actor_id="alice", action="submit"``
can hash identically, so an attacker who controls one field can forge a different
entry with the same hash. Length prefixes make each field's boundaries part of
what is hashed, so no arrangement of one field's content can imitate another's.

**What the chain does not prove.** Truncation at the *head* — deleting the newest
N entries — leaves a chain that is internally perfect, because the evidence that
they existed went with them. No self-contained log can detect this. It needs an
anchor kept somewhere the app's DB role cannot reach: :func:`head_checkpoint`
produces one to ship to a SIEM or WORM store, and :func:`verify_chain` checks
against it when given one. SR-AUD-03 (the app role holds no ``UPDATE`` or
``DELETE``) is the other half — see ``deploy/sql/001_audit_append_only.sql``.
Documented here rather than left implicit, because a chain presented as
tamper-proof when it is only tamper-*evident* invites exactly the reliance it
cannot carry.
"""

from __future__ import annotations

import datetime as dt
import enum
import hashlib
import hmac
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

__all__ = [
    "DEFAULT_AUDIT_RETENTION",
    "GENESIS_HASH",
    "ActorType",
    "AuditAction",
    "AuditEvent",
    "AuditOutcome",
    "ChainIntegrityError",
    "append_event",
    "compute_entry_hash",
    "expired_before",
    "head_checkpoint",
    "rehash",
    "verify_chain",
]

#: SR-AUD-04. The documented default; deployments may configure it, and
#: `ilip.core.config` surfaces it as `ILIP_AUDIT_RETENTION_DAYS`.
DEFAULT_AUDIT_RETENTION: Final[dt.timedelta] = dt.timedelta(days=365)

#: The `prev_hash` of the first entry. A fixed, non-empty sentinel: using the
#: empty string would make "first entry" and "entry whose predecessor was
#: deleted" indistinguishable.
GENESIS_HASH: Final[str] = "0" * 64

_HASH_VERSION: Final[str] = "ilip-audit-v1"


class ActorType(enum.StrEnum):
    """Who acted. Recorded separately from the id so a machine and a human with
    the same identifier string can never be conflated."""

    user = "user"
    machine = "machine"
    #: The platform acting on its own — retention jobs, scheduled expiry.
    system = "system"


class AuditOutcome(enum.StrEnum):
    """Whether the action succeeded. Failures are audited too: a denied
    authorisation attempt is often the more interesting record."""

    success = "success"
    failure = "failure"


class AuditAction(enum.StrEnum):
    """Every security-relevant action named by SR-AUD-01.

    The requirement lists these explicitly, so the enum is written to match it
    one-for-one and a coverage test asserts nothing on the list is missing.
    Adding an action here without auditing it at the call site is the failure
    this cannot catch; adding one to the spec without adding it here is.
    """

    # Authentication and session lifecycle.
    auth_succeeded = "auth.succeeded"
    auth_failed = "auth.failed"
    logout = "auth.logout"
    # Submission and analysis.
    submission_created = "submission.created"
    verdict_issued = "verdict.issued"
    artifact_accessed = "artifact.accessed"
    # The IOC gate.
    ioc_promoted = "ioc.promoted"
    ioc_revoked = "ioc.revoked"
    allowlist_proposed = "allowlist.proposed"
    allowlist_changed = "allowlist.changed"
    # Credentials and administration.
    token_issued = "token.issued"  # noqa: S105 - an action name, not a credential
    token_revoked = "token.revoked"  # noqa: S105 - an action name, not a credential
    device_enrolled = "device.enrolled"
    device_retired = "device.retired"
    role_assigned = "role.assigned"
    config_changed = "config.changed"


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One entry. Immutable by construction; the chain assumes it never changes."""

    seq: int
    tenant_id: str
    actor_type: ActorType
    actor_id: str
    action: AuditAction
    outcome: AuditOutcome
    target_type: str
    target_id: str
    trace_id: str
    at: dt.datetime
    prev_hash: str
    entry_hash: str
    #: SR-ATTR-01 attribution, carried on the audit entry as well as the event
    #: stream — an audit record that cannot say which device acted is half a
    #: record.
    device_id: str | None = None
    logon_session_id: str | None = None
    #: Action-specific detail. Kept flat and stringly-typed on purpose: it is
    #: hashed, and a nested structure would need a canonical form of its own.
    metadata: Mapping[str, str] = field(default_factory=dict)


class ChainIntegrityError(Exception):
    """The chain does not verify. Names where, and what kind of break it is."""

    def __init__(self, message: str, *, index: int | None = None) -> None:
        super().__init__(message)
        self.index = index


def _canonical_bytes(
    *,
    seq: int,
    tenant_id: str,
    actor_type: ActorType,
    actor_id: str,
    action: AuditAction,
    outcome: AuditOutcome,
    target_type: str,
    target_id: str,
    trace_id: str,
    at: dt.datetime,
    device_id: str | None,
    logon_session_id: str | None,
    metadata: Mapping[str, str],
    prev_hash: str,
) -> bytes:
    """Length-prefixed canonical encoding. See the module docstring on why.

    The timestamp is normalised to UTC and encoded to microsecond precision, so
    the same instant expressed in two offsets hashes identically — otherwise a
    replica writing ``+00:00`` and one writing ``Z`` would disagree about a
    chain neither had touched.
    """
    parts: list[bytes] = [
        _HASH_VERSION.encode(),
        str(seq).encode(),
        tenant_id.encode(),
        actor_type.value.encode(),
        actor_id.encode(),
        action.value.encode(),
        outcome.value.encode(),
        target_type.encode(),
        target_id.encode(),
        trace_id.encode(),
        at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f").encode(),
        (device_id or "").encode(),
        (logon_session_id or "").encode(),
        prev_hash.encode(),
    ]
    # Metadata is sorted so two dicts with the same pairs in different insertion
    # orders produce the same hash; keys and values are length-prefixed like
    # everything else, so a key containing a delimiter cannot fake a pair.
    parts.append(str(len(metadata)).encode())
    for key in sorted(metadata):
        parts.append(key.encode())
        parts.append(metadata[key].encode())

    encoded = bytearray()
    for part in parts:
        encoded.extend(str(len(part)).encode())
        encoded.extend(b":")
        encoded.extend(part)
    return bytes(encoded)


def compute_entry_hash(
    *,
    seq: int,
    tenant_id: str,
    actor_type: ActorType,
    actor_id: str,
    action: AuditAction,
    outcome: AuditOutcome,
    target_type: str,
    target_id: str,
    trace_id: str,
    at: dt.datetime,
    prev_hash: str,
    device_id: str | None = None,
    logon_session_id: str | None = None,
    metadata: Mapping[str, str] | None = None,
) -> str:
    """The hash an entry with this content must carry."""
    return hashlib.sha256(
        _canonical_bytes(
            seq=seq,
            tenant_id=tenant_id,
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
            metadata=metadata or {},
            prev_hash=prev_hash,
        )
    ).hexdigest()


def rehash(event: AuditEvent) -> str:
    """Recompute an existing entry's hash from its own fields."""
    return compute_entry_hash(
        seq=event.seq,
        tenant_id=event.tenant_id,
        actor_type=event.actor_type,
        actor_id=event.actor_id,
        action=event.action,
        outcome=event.outcome,
        target_type=event.target_type,
        target_id=event.target_id,
        trace_id=event.trace_id,
        at=event.at,
        prev_hash=event.prev_hash,
        device_id=event.device_id,
        logon_session_id=event.logon_session_id,
        metadata=event.metadata,
    )


def append_event(
    *,
    previous: AuditEvent | None,
    tenant_id: str,
    actor_type: ActorType,
    actor_id: str,
    action: AuditAction,
    target_type: str,
    target_id: str,
    trace_id: str,
    at: dt.datetime,
    outcome: AuditOutcome = AuditOutcome.success,
    device_id: str | None = None,
    logon_session_id: str | None = None,
    metadata: Mapping[str, str] | None = None,
) -> AuditEvent:
    """Build the next entry in the chain.

    ``previous`` is the current head, or ``None`` for the first entry. The
    sequence number and ``prev_hash`` come from it rather than from the caller —
    an append that let the caller choose either could fork the chain.
    """
    if at.tzinfo is None:
        raise ValueError("audit timestamps must be timezone-aware")

    seq = 0 if previous is None else previous.seq + 1
    prev_hash = GENESIS_HASH if previous is None else previous.entry_hash
    frozen_metadata = dict(metadata or {})

    entry_hash = compute_entry_hash(
        seq=seq,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        outcome=outcome,
        target_type=target_type,
        target_id=target_id,
        trace_id=trace_id,
        at=at,
        prev_hash=prev_hash,
        device_id=device_id,
        logon_session_id=logon_session_id,
        metadata=frozen_metadata,
    )
    return AuditEvent(
        seq=seq,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        outcome=outcome,
        target_type=target_type,
        target_id=target_id,
        trace_id=trace_id,
        at=at,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        device_id=device_id,
        logon_session_id=logon_session_id,
        metadata=frozen_metadata,
    )


def verify_chain(
    events: Iterable[AuditEvent],
    *,
    expected_head: str | None = None,
) -> None:
    """Verify a chain end to end. Raises :class:`ChainIntegrityError` on the
    first break, carrying the index so an investigation has somewhere to start.

    Detects content tampering, a rewritten link, reordering, and deletion from
    anywhere but the head. Pass ``expected_head`` — an anchor previously
    published by :func:`head_checkpoint` — to detect head truncation too, which
    is the one break the chain cannot see on its own.
    """
    entries: Sequence[AuditEvent] = list(events)
    if not entries:
        if expected_head is not None and expected_head != GENESIS_HASH:
            raise ChainIntegrityError(
                "audit log is empty but a non-genesis head was anchored: "
                "every entry has been deleted",
                index=0,
            )
        return

    expected_prev = GENESIS_HASH
    expected_seq = entries[0].seq

    if expected_seq != 0:
        raise ChainIntegrityError(
            f"chain does not start at sequence 0 (starts at {expected_seq}): "
            "entries have been removed from the tail",
            index=0,
        )

    for index, event in enumerate(entries):
        if event.seq != expected_seq:
            raise ChainIntegrityError(
                f"sequence break at index {index}: expected {expected_seq}, found {event.seq}",
                index=index,
            )
        if not hmac.compare_digest(event.prev_hash, expected_prev):
            raise ChainIntegrityError(
                f"broken link at index {index}: prev_hash does not match the "
                "preceding entry — an entry was altered, removed or reordered",
                index=index,
            )
        recomputed = rehash(event)
        if not hmac.compare_digest(event.entry_hash, recomputed):
            raise ChainIntegrityError(
                f"content tampering at index {index}: the entry does not hash to "
                "its recorded value",
                index=index,
            )
        expected_prev = event.entry_hash
        expected_seq += 1

    if expected_head is not None and not hmac.compare_digest(expected_prev, expected_head):
        raise ChainIntegrityError(
            "chain head does not match the anchored checkpoint: entries have "
            "been deleted from the head",
            index=len(entries) - 1,
        )


def head_checkpoint(events: Sequence[AuditEvent]) -> str:
    """The current head hash, to anchor outside the database.

    Publishing this somewhere the application's DB role cannot write is what
    closes the head-truncation gap described in the module docstring.
    """
    if not events:
        return GENESIS_HASH
    return events[-1].entry_hash


def expired_before(
    events: Iterable[AuditEvent],
    *,
    now: dt.datetime,
    retention: dt.timedelta = DEFAULT_AUDIT_RETENTION,
) -> list[AuditEvent]:
    """Entries past the retention window (SR-AUD-04).

    Returned rather than deleted. Retention against a hash chain is a real
    tension: removing the oldest entries breaks verification from sequence 0
    onwards, so a deployment that prunes must anchor a checkpoint at the new
    base first. Making this a query keeps that decision at the call site, where
    the anchor can be written, instead of burying an irreversible delete here.
    """
    cutoff = now - retention
    return [e for e in events if e.at < cutoff]
