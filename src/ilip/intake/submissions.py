"""The submission record, dedup, and idempotency — SPEC.md §5 step 4, SR-API-09.

**Dedup and idempotency are not the same control and must not share a mechanism.**

*Idempotency* is about one client and one request. A network timeout leaves the
client unsure whether its POST landed; it retries with the same
``Idempotency-Key`` and must get the same answer, not a second detonation. The
key is chosen by the client, scoped to that client, and a retry carrying the
same key with a *different* body is a conflict rather than a retry — otherwise
the key becomes a way to make two different requests answer as one.

*Dedup* is about many clients and one URL. Twenty people in a department receive
the same phishing mail and click within a minute of each other. Every one of
those clicks is a distinct event that must be attributed — so every one gets its
own submission row — but the URL only needs detonating once, and the other
nineteen are answered from the first.

That distinction is why dedup suppresses the *detonation* and not the *record*.
Collapsing twenty clicks into one submission would save a row and lose the
answer to "who else clicked this", which is the first question an incident
responder asks. The rows carry ``dedup_of`` pointing at the submission that was
actually detonated.

**The dedup window is per tenant.** Deployments are single-tenant today (D-01),
but a global window would mean one tenant's submission answering another's — a
side channel that reports whether some other organisation has seen a URL.
"""

from __future__ import annotations

import datetime as dt
import enum
import hashlib
from dataclasses import dataclass

__all__ = [
    "IdempotencyConflict",
    "IdempotencyRecord",
    "Submission",
    "SubmissionSource",
    "SubmissionStatus",
    "idempotency_fingerprint",
]


class SubmissionSource(enum.StrEnum):
    """Where the submission came from. ``email_gw`` exists as a source per D-03;
    no connector is built in v1."""

    extension = "extension"
    agent = "agent"
    api = "api"
    email_gw = "email_gw"


class SubmissionStatus(enum.StrEnum):
    queued = "queued"
    #: Answered from an earlier submission of the same URL. A terminal state
    #: here, not a pending one: nothing further will happen to this row.
    deduplicated = "deduplicated"
    running = "running"
    complete = "complete"
    failed = "failed"


@dataclass(frozen=True, slots=True)
class Submission:
    """One click, recorded. Immutable; status changes are new rows read back."""

    submission_id: str
    tenant_id: str
    identity_id: str
    trace_id: str
    url_raw: str
    url_canonical: str
    url_sha256: str
    source: SubmissionSource
    status: SubmissionStatus
    created_at: dt.datetime
    device_id: str | None = None
    device_session_id: str | None = None
    client_trace_id: str | None = None
    dedup_of: str | None = None

    @property
    def was_deduplicated(self) -> bool:
        return self.dedup_of is not None


class IdempotencyConflict(Exception):
    """The same key was replayed with a different request body."""


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    """What a key resolved to the first time it was used."""

    tenant_id: str
    subject_id: str
    key: str
    request_sha256: str
    submission_id: str
    created_at: dt.datetime
    expires_at: dt.datetime


def idempotency_fingerprint(
    *, url_canonical: str, source: SubmissionSource, device_id: str | None
) -> str:
    """Hash the parts of a request that make it *the same request*.

    The canonical URL rather than the raw one, so a retry that re-encodes a
    character is still a retry. The source and device are included because the
    same URL submitted by the same person from a different device is a different
    event to attribute, and answering it from the first would attach one click's
    evidence to another click's device.
    """
    parts = (url_canonical, source.value, device_id or "")
    encoded = b"".join(f"{len(part)}:{part}".encode() for part in parts)
    return hashlib.sha256(encoded).hexdigest()
