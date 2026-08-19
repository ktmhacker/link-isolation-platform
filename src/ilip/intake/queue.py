"""The job queue contract — SPEC.md §5 step 5, §4 (Q-1), SR-API-07.

**The payload carries no identity, and that is the whole point.** The detonation
zone is assume-breach: SPEC.md §3.2 gives it no network path back to the control
plane precisely because code running there is expected to be hostile. A job
descriptor naming the user, the device, the tenant or the session would hand
that zone the attribution data by another route — a courier instead of a socket.
So the job is the four things a detonation actually needs to do its work:

    schema_version, submission_id, url, caps_profile, trace_id

The submission ID is an opaque handle; resolving it to a person requires the
control-plane database, which the sandbox cannot reach. The trace ID is a
correlation token minted here, not the caller's — see
``ilip.api.routes.submissions``.

:data:`JOB_FIELDS` is the exhaustive, asserted key set. A field added to
:func:`build_job` without being added there fails
``tests/unit/intake/test_sr_api_job_payload.py``, which is the point: the
realistic way identity reaches the sandbox is not a decision to send it, it is
somebody adding ``user_id`` to a payload for a log line.

**Plain JSON, never pickle.** SPEC.md §4 declines Celery for this reason. Both
ends validate against the schema; the consumer (M5) treats a non-conforming job
as a security event rather than a parse error.

**Backpressure and the concurrency cap are questions about this queue**, which
is why :class:`JobQueue` answers them rather than a counter kept alongside it.

*Depth* is what is still owed to a consumer — waiting plus leased. Past
``ILIP_QUEUE_MAX_DEPTH`` intake returns 429 with ``Retry-After`` instead of
accepting work the fleet has no prospect of draining (SR-API-07). An unbounded
queue turns a load problem into a latency problem and then into a memory
problem, and the client learns nothing until it times out.

*In-flight* is what is leased but not yet acknowledged — which, once the
supervisor exists, is exactly the set of detonations currently running. Deriving
the number from the queue rather than from a counter the API increments is what
makes the cap leak-proof: there is no release step to forget, no slot stranded
by a crashed worker, and no second source of truth to drift. The *authoritative*
cap is the supervisor's, applied when it decides how much to lease (M5); this is
the early refusal, so a saturated fleet grows a queue instead of silently
growing two.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Final, Protocol

__all__ = [
    "JOB_FIELDS",
    "JOB_SCHEMA_VERSION",
    "InMemoryJobQueue",
    "Job",
    "JobQueue",
    "QueueUnavailable",
    "build_job",
    "encode_job",
]

JOB_SCHEMA_VERSION: Final[int] = 1

#: Every key a job may carry. Asserted, not documented.
JOB_FIELDS: Final[frozenset[str]] = frozenset(
    {"schema_version", "submission_id", "url", "caps_profile", "trace_id"}
)

#: The one profile in Stage 1. A name rather than a set of numbers, so the
#: sandbox's limits are chosen by the supervisor from its own configuration and
#: cannot be widened by whatever wrote the job.
DEFAULT_CAPS_PROFILE: Final[str] = "standard"


class QueueUnavailable(RuntimeError):
    """The queue could not be reached. Intake fails closed on this."""


@dataclass(frozen=True, slots=True)
class Job:
    """One unit of work for the detonation supervisor."""

    submission_id: str
    url: str
    trace_id: str
    caps_profile: str = DEFAULT_CAPS_PROFILE
    schema_version: int = JOB_SCHEMA_VERSION

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "submission_id": self.submission_id,
            "url": self.url,
            "caps_profile": self.caps_profile,
            "trace_id": self.trace_id,
        }


def build_job(
    *, submission_id: str, url: str, trace_id: str, caps_profile: str = DEFAULT_CAPS_PROFILE
) -> Job:
    """Construct a job from exactly the fields a detonation needs.

    Keyword-only and individually named: a signature taking a submission object
    would make it one attribute access to leak the submitter into the payload.
    """
    return Job(
        submission_id=submission_id, url=url, trace_id=trace_id, caps_profile=caps_profile
    )


def encode_job(job: Job) -> dict[str, str]:
    """Redis Streams field/value pairs. Values are strings on the wire."""
    payload = job.as_dict()
    unexpected = set(payload) - JOB_FIELDS
    if unexpected:
        # A belt-and-braces refusal at the boundary, in addition to the test.
        # The test catches the mistake in CI; this catches it if the mistake
        # arrives by a path the test does not cover.
        raise ValueError(f"job payload carries unexpected fields: {sorted(unexpected)}")
    return {
        key: value if isinstance(value, str) else json.dumps(value)
        for key, value in payload.items()
    }


class JobQueue(Protocol):
    """What intake needs from a queue, and nothing more."""

    async def enqueue(self, job: Job) -> str:
        """Append the job. Returns the queue's message id. Raises
        :class:`QueueUnavailable` if it could not be written."""

    async def depth(self) -> int:
        """Jobs waiting or leased — the backlog, not the stream's length."""

    async def in_flight(self) -> int:
        """Jobs leased to a consumer and not yet acknowledged."""


class InMemoryJobQueue:
    """A list. For the unit suite and a single-replica dev stack only.

    The application refuses to use this outside dev/test: with two replicas each
    would hold half the work and the supervisor would see none of it.
    """

    def __init__(self) -> None:
        self.jobs: list[Job] = []
        self.leased = 0
        self._sequence = 0

    async def enqueue(self, job: Job) -> str:
        encode_job(job)  # same validation the real backend applies
        self._sequence += 1
        self.jobs.append(job)
        return f"0-{self._sequence}"

    async def depth(self) -> int:
        return len(self.jobs)

    async def in_flight(self) -> int:
        # Nothing leases from this queue, so nothing is ever running. Tests that
        # exercise the cap set `leased` directly.
        return self.leased
