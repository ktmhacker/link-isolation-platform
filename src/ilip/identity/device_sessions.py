"""The device-usage timeline — SR-ATTR-03.

SPEC.md §8.3 models device identity and user identity separately and correlates
them by time, because the mapping between them is the part that changes. A
`device_session` is one interval of one user being logged on to one device.

The property that matters is **historical answerability**: "who was on this
machine at 14:05 last Tuesday" must stay answerable after the machine has been
reassigned three times. That rules out the obvious design — a `current_user`
column on the device — because reassignment overwrites the answer to every
question about the past. So sessions are intervals, they are never mutated after
they close, and queries take the time they are asking about as an argument.

Intervals are half-open, ``[started_at, ended_at)``. An event landing exactly on
a handover instant belongs to the session starting then, not the one ending —
without a stated convention, a boundary event is attributed to two users or to
none, and both are wrong in an investigation.

An open session (``ended_at is None``) runs to the query time. Sessions are left
open on purpose when a machine crashes or an agent dies mid-shift: closing them
by guesswork would fabricate an ``ended_at`` that reads as evidence.
"""

from __future__ import annotations

import datetime as dt
import enum
import secrets
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace

__all__ = [
    "DeviceSession",
    "LogonType",
    "TimelineError",
    "close_device_session",
    "devices_used_by",
    "open_device_session",
    "session_at",
    "sessions_for_device",
    "users_on_device",
]


class LogonType(enum.StrEnum):
    """How the user got onto the machine.

    Kept because the answer changes what an event means: the same action from an
    ``interactive`` logon and from a ``remote_interactive`` one are different
    stories, and ``service`` is not a person at all.
    """

    interactive = "interactive"
    remote_interactive = "remote_interactive"
    network = "network"
    service = "service"
    unlock = "unlock"

    @property
    def is_human(self) -> bool:
        """Whether this logon represents a person sitting at, or driving, the box."""
        return self in (
            LogonType.interactive,
            LogonType.remote_interactive,
            LogonType.unlock,
        )


class TimelineError(ValueError):
    """A device session was refused as inconsistent."""


@dataclass(frozen=True, slots=True)
class DeviceSession:
    """One interval of one identity being logged on to one device."""

    session_id: str
    device_id: str
    identity_id: str
    logon_session_id: str
    logon_type: LogonType
    started_at: dt.datetime
    ended_at: dt.datetime | None = None

    @property
    def is_open(self) -> bool:
        return self.ended_at is None

    def covers(self, when: dt.datetime) -> bool:
        """Half-open containment: ``started_at <= when < ended_at``."""
        if when < self.started_at:
            return False
        if self.ended_at is None:
            return True
        return when < self.ended_at

    def overlaps(self, start: dt.datetime, end: dt.datetime) -> bool:
        """Whether this session intersects the half-open window ``[start, end)``."""
        if self.ended_at is not None and self.ended_at <= start:
            return False
        return self.started_at < end


def open_device_session(
    *,
    device_id: str,
    identity_id: str,
    logon_session_id: str,
    logon_type: LogonType,
    now: dt.datetime,
    session_id: str | None = None,
) -> DeviceSession:
    """Record a logon."""
    if now.tzinfo is None:
        raise TimelineError("device session timestamps must be timezone-aware")
    if not device_id or not identity_id or not logon_session_id:
        raise TimelineError(
            "a device session needs a device, an identity and a logon session id; "
            "an event that cannot name all three is unattributable"
        )
    return DeviceSession(
        session_id=session_id or secrets.token_hex(16),
        device_id=device_id,
        identity_id=identity_id,
        logon_session_id=logon_session_id,
        logon_type=logon_type,
        started_at=now,
    )


def close_device_session(session: DeviceSession, *, now: dt.datetime) -> DeviceSession:
    """Record a logoff. Idempotent; never moves an ``ended_at`` already set."""
    if now.tzinfo is None:
        raise TimelineError("device session timestamps must be timezone-aware")
    if session.ended_at is not None:
        return session
    if now < session.started_at:
        # A session that ends before it starts is a clock problem upstream.
        # Recording it would put a negative-length interval into the evidence.
        raise TimelineError("a device session cannot end before it started")
    return replace(session, ended_at=now)


def sessions_for_device(
    device_id: str, sessions: Iterable[DeviceSession]
) -> list[DeviceSession]:
    """Every session on a device, oldest first."""
    return sorted(
        (s for s in sessions if s.device_id == device_id),
        key=lambda s: s.started_at,
    )


def session_at(
    device_id: str, when: dt.datetime, sessions: Iterable[DeviceSession]
) -> DeviceSession | None:
    """The session that was live on a device at an instant.

    Returns the most recently started covering session. Overlapping sessions on
    one device are real — a service logon runs underneath an interactive one —
    so "the newest one that covers this instant" is the useful answer rather
    than an error.
    """
    covering = [s for s in sessions if s.device_id == device_id and s.covers(when)]
    if not covering:
        return None
    return max(covering, key=lambda s: s.started_at)


def users_on_device(
    device_id: str,
    sessions: Iterable[DeviceSession],
    *,
    start: dt.datetime | None = None,
    end: dt.datetime | None = None,
) -> list[str]:
    """Which identities used a device, optionally within ``[start, end)``.

    Sorted and de-duplicated. This is the SR-ATTR-03 question asked of the
    device: it must keep answering correctly after the device is reassigned,
    which it does because closed sessions are never rewritten.
    """
    matches = _window(sessions, start, end)
    return sorted({s.identity_id for s in matches if s.device_id == device_id})


def devices_used_by(
    identity_id: str,
    sessions: Iterable[DeviceSession],
    *,
    start: dt.datetime | None = None,
    end: dt.datetime | None = None,
) -> list[str]:
    """The same question from the other side: which devices did a user use.

    Both directions are needed for the §8.3 anomaly signals — a user appearing
    on an unusual device, and a device with an unusual user, are different
    queries over the same intervals.
    """
    matches = _window(sessions, start, end)
    return sorted({s.device_id for s in matches if s.identity_id == identity_id})


def _window(
    sessions: Iterable[DeviceSession],
    start: dt.datetime | None,
    end: dt.datetime | None,
) -> Sequence[DeviceSession]:
    materialised = list(sessions)
    if start is None and end is None:
        return materialised
    lower = start or dt.datetime.min.replace(tzinfo=dt.UTC)
    upper = end or dt.datetime.max.replace(tzinfo=dt.UTC)
    if upper <= lower:
        raise TimelineError("query window must be non-empty and ordered")
    return [s for s in materialised if s.overlaps(lower, upper)]
