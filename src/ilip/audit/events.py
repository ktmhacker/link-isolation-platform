"""Event attribution and SIEM normalisation — SR-ATTR-01, SR-ATTR-04.

Two requirements meet here. SR-ATTR-01 says every event carries ``trace_id``,
``device_id``, ``user_id``, ``logon_session_id`` and a server timestamp.
SR-ATTR-04 says events are emitted in **ECS** and **OCSF** shapes with the mapped
field set, so a SIEM can correlate host-based and user-based threats
independently — the same event has to be findable by "what happened on this
host" and by "what did this person do", and those are different indexes.

**The server clock is the timestamp.** A client-reported time is kept, but under
``claimed_at`` and never as ``event_time``. An endpoint agent's clock is set by
whoever controls the endpoint, and an attacker who can pick the timestamp can
sort their actions to before the alert that caught them. Keeping both means a
disagreement between them is itself a signal rather than a silent overwrite.

**Both shapes, from one envelope.** Emitting ECS and deriving OCSF from it later
would make OCSF a lossy view of a lossy view. :class:`EventEnvelope` is the
internal truth and each emitter is a total function of it, so a field missing
from one shape is a mapping bug rather than an upstream one.
"""

from __future__ import annotations

import datetime as dt
import enum
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import urlsplit

__all__ = [
    "ECS_VERSION",
    "OCSF_VERSION",
    "EventEnvelope",
    "EventOutcome",
    "ThreatIndicator",
    "to_ecs",
    "to_ocsf",
]

ECS_VERSION: Final[str] = "8.11.0"
OCSF_VERSION: Final[str] = "1.1.0"


class EventOutcome(enum.StrEnum):
    success = "success"
    failure = "failure"
    unknown = "unknown"


#: OCSF status_id, per the OCSF base event class. Mapped explicitly rather than
#: by ordinal so a reordering of `EventOutcome` cannot silently relabel events.
_OCSF_STATUS_ID: Final[dict[EventOutcome, int]] = {
    EventOutcome.unknown: 0,
    EventOutcome.success: 1,
    EventOutcome.failure: 2,
}


@dataclass(frozen=True, slots=True)
class ThreatIndicator:
    """An indicator attached to an event, in the `threat.indicator.*` sense."""

    type: str
    value: str
    confidence: int | None = None
    provider: str | None = None


@dataclass(frozen=True, slots=True)
class EventEnvelope:
    """The internal event. Every emitted shape is a projection of this.

    The four attribution fields are required positionally at the top, without
    defaults, so an event that cannot name its actor fails to construct rather
    than emitting a record nobody can act on (SR-ATTR-01).
    """

    trace_id: str
    device_id: str
    user_id: str
    logon_session_id: str
    #: Authoritative. Server-assigned, UTC.
    event_time: dt.datetime
    action: str
    outcome: EventOutcome = EventOutcome.unknown
    #: Display only, and never used as identity — same rule as everywhere else.
    hostname: str | None = None
    user_name: str | None = None
    url: str | None = None
    #: What the endpoint said the time was. A claim, retained for comparison.
    claimed_at: dt.datetime | None = None
    indicators: tuple[ThreatIndicator, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        missing = [
            name
            for name in ("trace_id", "device_id", "user_id", "logon_session_id")
            if not getattr(self, name)
        ]
        if missing:
            raise ValueError(
                "SR-ATTR-01: every event must carry "
                f"{', '.join(missing)}; an unattributable event is not emitted"
            )
        if self.event_time.tzinfo is None:
            raise ValueError("event_time must be timezone-aware and server-assigned")
        if self.claimed_at is not None and self.claimed_at.tzinfo is None:
            raise ValueError("claimed_at must be timezone-aware")

    @property
    def clock_skew(self) -> dt.timedelta | None:
        """How far the endpoint's clock was from the server's, if it said.

        Surfaced rather than discarded: a large skew is either a broken clock or
        an endpoint trying to choose when its actions appear to have happened.
        """
        if self.claimed_at is None:
            return None
        return self.claimed_at - self.event_time

    @property
    def url_domain(self) -> str | None:
        if not self.url:
            return None
        return urlsplit(self.url).hostname or None


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.UTC).isoformat().replace("+00:00", "Z")


def to_ecs(event: EventEnvelope) -> dict[str, Any]:
    """Emit the Elastic Common Schema shape (SR-ATTR-04).

    Nested-object form, not dotted keys. Both are legal ECS; the nested form is
    what Elasticsearch stores, and picking one and holding it stops downstream
    consumers having to handle two.
    """
    doc: dict[str, Any] = {
        "@timestamp": _iso(event.event_time),
        "ecs": {"version": ECS_VERSION},
        "event": {
            "action": event.action,
            "outcome": event.outcome.value,
            "kind": "event",
            "module": "ilip",
        },
        "host": {"id": event.device_id},
        "user": {"id": event.user_id},
        # `related.*` is what makes an entity pivot work in a SIEM: one query
        # finds every event touching a host or user regardless of which field
        # the value happened to land in.
        "related": {"hosts": [event.device_id], "user": [event.user_id]},
        "trace_id": event.trace_id,
        "ilip": {
            "trace_id": event.trace_id,
            "logon_session_id": event.logon_session_id,
        },
    }

    if event.hostname:
        doc["host"]["name"] = event.hostname
        doc["related"]["hosts"].append(event.hostname)
    if event.user_name:
        doc["user"]["name"] = event.user_name
        doc["related"]["user"].append(event.user_name)
    if event.url:
        doc["url"] = {"full": event.url}
        domain = event.url_domain
        if domain:
            doc["url"]["domain"] = domain
    if event.claimed_at is not None:
        # Namespaced under ilip, never into `@timestamp`.
        doc["ilip"]["claimed_at"] = _iso(event.claimed_at)
        doc["ilip"]["clock_skew_seconds"] = (event.clock_skew or dt.timedelta()).total_seconds()
    if event.indicators:
        doc["threat"] = {
            "indicator": [
                {
                    k: v
                    for k, v in (
                        ("type", i.type),
                        ("name", i.value),
                        ("confidence", i.confidence),
                        ("provider", i.provider),
                    )
                    if v is not None
                }
                for i in event.indicators
            ]
        }
    if event.extra:
        doc["ilip"].update(event.extra)
    return doc


def to_ocsf(event: EventEnvelope) -> dict[str, Any]:
    """Emit the OCSF shape (SR-ATTR-04).

    OCSF keeps time as epoch milliseconds and carries its own class/activity
    taxonomy. The mapped entity fields are the same facts as the ECS document,
    which the conformance tests assert directly rather than by inspection.
    """
    doc: dict[str, Any] = {
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "ILIP", "vendor_name": "ILIP"},
            "correlation_uid": event.trace_id,
        },
        "time": int(event.event_time.timestamp() * 1000),
        "activity_name": event.action,
        "status": event.outcome.value,
        "status_id": _OCSF_STATUS_ID[event.outcome],
        "device": {"uid": event.device_id},
        "actor": {"user": {"uid": event.user_id}, "session": {"uid": event.logon_session_id}},
        "unmapped": {"trace_id": event.trace_id},
    }

    if event.hostname:
        doc["device"]["hostname"] = event.hostname
    if event.user_name:
        doc["actor"]["user"]["name"] = event.user_name
    if event.url:
        doc["url"] = {"url_string": event.url}
        domain = event.url_domain
        if domain:
            doc["url"]["hostname"] = domain
    if event.claimed_at is not None:
        doc["unmapped"]["claimed_at"] = _iso(event.claimed_at)
        doc["unmapped"]["clock_skew_seconds"] = (
            event.clock_skew or dt.timedelta()
        ).total_seconds()
    if event.indicators:
        doc["observables"] = [
            {k: v for k, v in (("type", i.type), ("value", i.value)) if v is not None}
            for i in event.indicators
        ]
    if event.extra:
        doc["unmapped"].update(event.extra)
    return doc
