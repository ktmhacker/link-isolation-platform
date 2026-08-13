"""In-process state backing the M2 routes.

**This is a stand-in for the persistence layer, and is labelled as one.** M2's
job is identity, authorisation, attribution and audit — the rules. M3 introduces
Postgres and the repositories that hold them. Wiring the routes against an
in-memory store now means the authorisation tests exercise the real dependency
chain (authenticate → resolve principal → check permission → audit) rather than
a mock of it, and swapping the store for a repository later changes this file and
not the rules.

What is deliberately *not* faked: the audit chain is the real
:mod:`ilip.audit.chain`, the tokens are real machine tokens, the sessions are
real sessions. Only the container is temporary.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from ilip.audit.chain import (
    ActorType,
    AuditAction,
    AuditEvent,
    AuditOutcome,
    append_event,
    head_checkpoint,
)
from ilip.identity.device_sessions import DeviceSession
from ilip.identity.devices import Device, EnrollmentCredential
from ilip.identity.rbac import Principal
from ilip.identity.sessions import Session
from ilip.identity.tokens import MachineToken

__all__ = ["Store"]


@dataclass
class Store:
    """Everything the API needs to answer a request, held in memory."""

    #: Keyed by certificate fingerprint — the lookup an authenticating device does.
    devices_by_fingerprint: dict[str, Device] = field(default_factory=dict)
    devices_by_id: dict[str, Device] = field(default_factory=dict)
    enrollment_credentials: dict[str, EnrollmentCredential] = field(default_factory=dict)
    device_sessions: list[DeviceSession] = field(default_factory=list)

    #: Keyed by the *hash* of the session identifier; the plaintext is never held.
    sessions: dict[str, Session] = field(default_factory=dict)
    #: Keyed by key_id, which is exactly why the key_id exists.
    tokens: dict[str, MachineToken] = field(default_factory=dict)

    audit: list[AuditEvent] = field(default_factory=list)
    allowlist_proposals: list[dict[str, str]] = field(default_factory=list)
    allowlist: list[dict[str, str]] = field(default_factory=list)

    def record_device(self, device: Device) -> None:
        self.devices_by_fingerprint[device.pubkey_fingerprint] = device
        self.devices_by_id[device.device_id] = device

    def audit_head(self) -> str:
        return head_checkpoint(self.audit)

    def write_audit(
        self,
        *,
        principal: Principal | None,
        action: AuditAction,
        target_type: str,
        target_id: str,
        trace_id: str,
        at: dt.datetime,
        outcome: AuditOutcome = AuditOutcome.success,
        tenant_id: str = "default",
        metadata: dict[str, str] | None = None,
    ) -> AuditEvent:
        """Append to the chain. The only way audit entries are created.

        An unauthenticated caller still produces an entry — with actor ``system``
        and the anonymous id — because a rejected authentication attempt is one
        of the events SR-AUD-01 exists to capture, and dropping it would make the
        log silent about precisely the traffic worth reviewing.
        """
        if principal is None:
            actor_type = ActorType.system
            actor_id = "anonymous"
            device_id = None
            logon_session_id = None
        else:
            actor_type = ActorType.machine if principal.is_machine else ActorType.user
            actor_id = principal.subject_id
            device_id = principal.device_id
            logon_session_id = principal.logon_session_id

        event = append_event(
            previous=self.audit[-1] if self.audit else None,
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
        )
        self.audit.append(event)
        return event
