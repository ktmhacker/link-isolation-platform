"""Security alerts from the result channel — SR-SUP-11.

"An invalid or suspicious result MUST raise a security alert, not a routine
error." The distinction is the requirement, so it is a distinct type rather than
a log level: a malformed result arriving through the one channel that connects
the assume-breach zone to the control plane is either a bug in the sandbox agent
or an attempt on the parser, and at the point of rejection those are
indistinguishable. Treating it as a routine failure means the first real attempt
looks exactly like the hundred parse errors before it.

**Why not the audit chain.** :class:`ilip.audit.events.EventEnvelope` requires
four attribution fields — device, user, logon session — and requires them
without defaults so that an event which cannot name its actor fails to construct
(SR-ATTR-01). That is right for the control plane and impossible here: the
detonation zone has no identity by design (SR-DET-02), so the supervisor has no
actor to name beyond the submission. Forcing this through the audit envelope
would mean inventing four fields, and an audit record with invented attribution
is worse than no audit record.

The alert therefore carries what it can actually know — which job, which
rejection, which container — and is emitted on its own channel.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Protocol

from ilip.core.logging import get_logger

__all__ = [
    "AlertSink",
    "RecordingAlertSink",
    "SecurityAlert",
    "StructlogAlertSink",
]

_log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    """One suspicious thing the supervisor saw."""

    #: A stable machine-readable name: ``result_rejected``,
    #: ``artifact_symlink_refused``, ``result_directory_over_budget``.
    kind: str
    #: The rejection reason from :class:`ilip.detonation.contract.ResultRejection`
    #: where there is one.
    reason: str
    submission_id: str
    trace_id: str
    job_id: str
    detail: str = ""
    at: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "reason": self.reason,
            "submission_id": self.submission_id,
            "trace_id": self.trace_id,
            "job_id": self.job_id,
            "detail": self.detail,
            "at": self.at.isoformat(),
        }


class AlertSink(Protocol):
    """Where alerts go. A Protocol so tests can assert on them directly."""

    def emit(self, alert: SecurityAlert) -> None: ...


class StructlogAlertSink:
    """The shipping sink. Warning level, distinct event name, never swallowed."""

    def emit(self, alert: SecurityAlert) -> None:
        payload = alert.as_dict()
        # `event` is structlog's own message keyword. A payload carrying a key
        # by that name raises TypeError and takes the caller down with it —
        # which is exactly how the M4 connection log lost every record it was
        # supposed to write. There is no `event` key here, and this pop keeps it
        # that way if one is ever added.
        payload.pop("event", None)
        _log.warning("supervisor_security_alert", **payload)


class RecordingAlertSink:
    """Keeps alerts in a list. For the test suite."""

    def __init__(self) -> None:
        self.alerts: list[SecurityAlert] = []

    def emit(self, alert: SecurityAlert) -> None:
        self.alerts.append(alert)

    def kinds(self) -> list[str]:
        return [alert.kind for alert in self.alerts]
