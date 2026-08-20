"""The gateway's connection log — SR-EGW-08.

SPEC.md §6.1 draws the distinction this module exists for: *sandbox-side logs
are treated as claims; gateway-side logs are treated as facts.* Everything the
detonation container reports about where it went is a statement by attacker-run
code. The gateway's record is the corroboration, and it is only corroboration if
the zone cannot reach it — which is why the requirement is not "log every
connection" but "log every connection **outside the detonation zone**".

In Stage 1 that property comes from the topology rather than from anything in
this file. Records are written to the gateway's stdout, the container runtime
collects them, and the collected stream lives on the host — a place a container
on an ``internal: true`` network has no route to and no handle on. The zone
cannot append to it, cannot truncate it, and cannot read it back. Shipping to a
log collector on the control plane would be *worse*, not better: it would need a
route from the gateway to the control plane, and that route is precisely what
§3.2 forbids.

**Four events, and the reason there are four rather than one.** A denial has to
be distinguishable from a failure, and both from a success, without parsing a
message string; and a transfer that is cut short by a budget has to be
distinguishable from one that finished. "The page was 4 MB" and "the page was cut
off at 4 MB" support opposite conclusions in an investigation.

Nothing here carries user, device, tenant, or session identity. The job id and
the trace id are the only correlation keys, and they are the same two the job
descriptor is allowed to carry (SR-DET-02). Resolving a trace back to a submitter
is a query against the control plane's audit log, performed by someone who is
authorised to make it — not a field sitting in a log the detonation zone's
traffic generated.
"""

from __future__ import annotations

import datetime as dt
import enum
from dataclasses import dataclass, field
from typing import Any, Protocol

from ilip.core.addresses import IpAddress
from ilip.core.logging import get_logger
from ilip.egress.policy import DenyReason

__all__ = [
    "ConnectionLog",
    "ConnectionRecord",
    "EgressEvent",
    "RecordingConnectionLog",
    "StructlogConnectionLog",
]

_log = get_logger("ilip.egress.connection")


class EgressEvent(enum.StrEnum):
    dns = "dns_answer"
    decision = "policy_decision"
    connect = "connection_attempt"
    transfer = "transfer_complete"


@dataclass(frozen=True, slots=True)
class ConnectionRecord:
    """One line of the gateway's account of itself."""

    event: EgressEvent
    at: dt.datetime
    trace_id: str
    job_id: str
    host: str
    port: int
    scheme: str
    #: Every address the resolver returned, not only the one connected to. A
    #: rebinding attempt is visible as a host that answered differently between
    #: two records, and that is only visible if the whole answer set is kept.
    addresses: tuple[str, ...] = ()
    pinned_address: str | None = None
    allowed: bool | None = None
    reason: str | None = None
    method: str | None = None
    status: int | None = None
    bytes_sent: int = 0
    bytes_received: int = 0
    #: True when a budget or timeout ended the exchange rather than the peer.
    truncated: bool = False
    #: The redirect hop this record belongs to; 0 is the submitted URL.
    hop: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "event": self.event.value,
            "at": self.at.isoformat(),
            "trace_id": self.trace_id,
            "job_id": self.job_id,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "addresses": list(self.addresses),
            "pinned_address": self.pinned_address,
            "allowed": self.allowed,
            "reason": self.reason,
            "method": self.method,
            "status": self.status,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "truncated": self.truncated,
            "hop": self.hop,
        }


class ConnectionLog(Protocol):
    def record(self, entry: ConnectionRecord) -> None: ...


class StructlogConnectionLog:
    """The production sink: one structured line per record, on stdout.

    Routed through :mod:`ilip.core.logging`, so the secret scrubber applies. That
    matters more here than elsewhere: this log is written about attacker-chosen
    hostnames and attacker-chosen headers, and it is the log most likely to have
    something unexpected interpolated into it.
    """

    def record(self, entry: ConnectionRecord) -> None:
        payload = entry.as_dict()
        # `event` is structlog's own name for the log message, and it is already
        # what names this line. Passing it again as a keyword raises TypeError
        # from inside the logging call — which, on this path, took the whole
        # connection handler with it: the client got a closed socket rather than
        # a refusal, and the gateway logged a traceback instead of a decision.
        # Fail-closed in effect, and useless as a record of anything.
        payload.pop("event", None)
        _log.info(f"egress_{entry.event.value}", **payload)


@dataclass(slots=True)
class RecordingConnectionLog:
    """An in-memory sink for tests, which assert on records rather than on text."""

    entries: list[ConnectionRecord] = field(default_factory=list)

    def record(self, entry: ConnectionRecord) -> None:
        self.entries.append(entry)

    def of(self, event: EgressEvent) -> list[ConnectionRecord]:
        return [entry for entry in self.entries if entry.event is event]

    def denials(self) -> list[ConnectionRecord]:
        return [entry for entry in self.entries if entry.allowed is False]

    def reasons(self) -> list[str]:
        return [entry.reason for entry in self.entries if entry.reason is not None]


def address_strings(addresses: tuple[IpAddress, ...]) -> tuple[str, ...]:
    return tuple(str(address) for address in addresses)


def reason_of(reason: DenyReason | None) -> str | None:
    return reason.value if reason is not None else None
