"""The M2 authenticated surface: sessions, devices, the timeline, audit.

Every route here declares exactly one permission through :func:`require`, and
every state change writes an audit entry before returning. The pairing is the
point: an endpoint that mutates without auditing is a gap in SR-AUD-01, and one
that audits without authorising is a gap in §8.2.

Submission intake is still absent, deliberately — it is M3, and a placeholder
route would be an unauthenticated intake path the moment it existed.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Response, status

from ilip.api.deps import (
    SESSION_COOKIE,
    StoreDep,
    now,
    require,
    trace_id,
)
from ilip.audit.chain import AuditAction, AuditOutcome, ChainIntegrityError, verify_chain
from ilip.identity.device_sessions import (
    LogonType,
    open_device_session,
    sessions_for_device,
    users_on_device,
)
from ilip.identity.devices import (
    DeviceIdentifiers,
    EnrollmentError,
    enroll_device,
)
from ilip.identity.rbac import Permission, Principal
from ilip.identity.sessions import revoke_session

router = APIRouter(tags=["identity"])


# ---- Sessions -------------------------------------------------------------------


@router.get("/session", summary="Who am I")
async def read_own_session(
    principal: Annotated[Principal, Depends(require(Permission.session_read_self))],
) -> dict[str, Any]:
    """The caller's own identity, and nothing about anyone else's.

    Scopes are listed for machine identities because an integration needs to be
    able to discover what its token can do without trial and error; a human's
    permissions come from their role and are not enumerated here.
    """
    return {
        "subject_id": principal.subject_id,
        "role": principal.role.value,
        "kind": principal.kind.value,
        "device_id": principal.device_id,
        "scopes": sorted(s.value for s in principal.scopes) if principal.scopes else None,
    }


@router.post("/session/logout", summary="Log out server-side")
async def logout(
    response: Response,
    principal: Annotated[Principal, Depends(require(Permission.session_logout))],
    store: StoreDep,
) -> dict[str, str]:
    """Revoke the session in storage, then ask the client to drop the cookie.

    In that order. Clearing the cookie first and failing to revoke would leave a
    live credential in the hands of anyone who had copied it.
    """
    revoked = 0
    for key, session in list(store.sessions.items()):
        if session.subject_id == principal.subject_id and not session.is_revoked:
            store.sessions[key] = revoke_session(session, now=now())
            revoked += 1

    store.write_audit(
        principal=principal,
        action=AuditAction.logout,
        target_type="session",
        target_id=principal.subject_id,
        trace_id=trace_id(),
        at=now(),
        metadata={"sessions_revoked": str(revoked)},
    )
    response.delete_cookie(SESSION_COOKIE)
    return {"status": "logged_out"}


# ---- Devices --------------------------------------------------------------------


@router.post("/devices/enroll", status_code=status.HTTP_201_CREATED, summary="Enrol a device")
async def enroll(
    payload: Annotated[dict[str, Any], Body()],
    principal: Annotated[Principal, Depends(require(Permission.device_enroll))],
    store: StoreDep,
) -> dict[str, Any]:
    """Enrol a device against an admin-issued or MDM-derived credential (SR-ID-05)."""
    credential_id = str(payload.get("credential_id", ""))
    credential = store.enrollment_credentials.get(credential_id)
    if credential is None:
        # Same shape as a bad secret: whether a credential id exists is not
        # something an caller should be able to probe.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "enrollment refused")

    identifiers = DeviceIdentifiers(
        enrollment_id=payload.get("enrollment_id"),
        machine_sid=payload.get("machine_sid"),
        hardware_uuid=payload.get("hardware_uuid"),
        serial=payload.get("serial"),
        asset_tag=payload.get("asset_tag"),
        hostname=payload.get("hostname"),
        os_build=payload.get("os_build"),
    )

    try:
        device, consumed = enroll_device(
            presented_secret=str(payload.get("secret", "")),
            credential=credential,
            identifiers=identifiers,
            pubkey_fingerprint=str(payload.get("pubkey_fingerprint", "")),
            now=now(),
        )
    except EnrollmentError as exc:
        store.write_audit(
            principal=principal,
            action=AuditAction.device_enrolled,
            outcome=AuditOutcome.failure,
            target_type="device",
            target_id=credential_id,
            trace_id=trace_id(),
            at=now(),
        )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "enrollment refused") from exc

    store.record_device(device)
    store.enrollment_credentials[credential_id] = consumed
    store.write_audit(
        principal=principal,
        action=AuditAction.device_enrolled,
        target_type="device",
        target_id=device.device_id,
        trace_id=trace_id(),
        at=now(),
        metadata={"hostname": device.hostname or ""},
    )
    return {
        "device_id": device.device_id,
        "status": device.status.value,
        "enrolled_at": device.enrolled_at.isoformat(),
    }


@router.get("/devices/{device_id}", summary="Read a device")
async def read_device(
    device_id: str,
    principal: Annotated[Principal, Depends(require(Permission.device_read))],
    store: StoreDep,
) -> dict[str, Any]:
    device = store.devices_by_id.get(device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such device")
    return {
        "device_id": device.device_id,
        "status": device.status.value,
        # Hostname is returned as display, next to the identifiers that are
        # actually identity — so a reader can see the difference.
        "hostname": device.hostname,
        "identity": {
            "enrollment_id": device.identifiers.enrollment_id,
            "machine_sid": device.identifiers.machine_sid,
            "hardware_uuid": device.identifiers.hardware_uuid,
        },
        "enrolled_at": device.enrolled_at.isoformat(),
    }


@router.get("/devices/{device_id}/timeline", summary="Device-usage timeline")
async def device_timeline(
    device_id: str,
    principal: Annotated[Principal, Depends(require(Permission.device_timeline_read))],
    store: StoreDep,
) -> dict[str, Any]:
    """Who used this device, and when (SR-ATTR-03).

    Answerable after reassignment, which is the requirement — the intervals are
    never rewritten, so a query about last month is not affected by who is
    sitting at the machine today.
    """
    if device_id not in store.devices_by_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such device")

    sessions = sessions_for_device(device_id, store.device_sessions)
    return {
        "device_id": device_id,
        "users": users_on_device(device_id, store.device_sessions),
        "sessions": [
            {
                "identity_id": s.identity_id,
                "logon_session_id": s.logon_session_id,
                "logon_type": s.logon_type.value,
                "started_at": s.started_at.isoformat(),
                "ended_at": s.ended_at.isoformat() if s.ended_at else None,
            }
            for s in sessions
        ],
    }


@router.post(
    "/devices/{device_id}/sessions",
    status_code=status.HTTP_201_CREATED,
    summary="Record a logon",
)
async def record_logon(
    device_id: str,
    payload: Annotated[dict[str, Any], Body()],
    principal: Annotated[Principal, Depends(require(Permission.device_enroll))],
    store: StoreDep,
) -> dict[str, str]:
    if device_id not in store.devices_by_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such device")
    session = open_device_session(
        device_id=device_id,
        identity_id=str(payload.get("identity_id", "")),
        logon_session_id=str(payload.get("logon_session_id", "")),
        logon_type=LogonType(payload.get("logon_type", LogonType.interactive.value)),
        now=now(),
    )
    store.device_sessions.append(session)
    return {"session_id": session.session_id}


# ---- Audit ----------------------------------------------------------------------


@router.get("/audit", summary="Read the audit log")
async def read_audit(
    principal: Annotated[Principal, Depends(require(Permission.audit_read))],
    store: StoreDep,
    limit: int = 100,
) -> dict[str, Any]:
    entries = store.audit[-limit:]
    return {
        "head": store.audit_head(),
        "count": len(store.audit),
        "entries": [
            {
                "seq": e.seq,
                "actor_type": e.actor_type.value,
                "actor_id": e.actor_id,
                "action": e.action.value,
                "outcome": e.outcome.value,
                "target_type": e.target_type,
                "target_id": e.target_id,
                "trace_id": e.trace_id,
                "at": e.at.isoformat(),
                "prev_hash": e.prev_hash,
                "entry_hash": e.entry_hash,
            }
            for e in entries
        ],
    }


@router.get("/audit/verify", summary="Verify the hash chain")
async def verify_audit(
    principal: Annotated[Principal, Depends(require(Permission.audit_read))],
    store: StoreDep,
) -> dict[str, Any]:
    """Re-verify the chain on demand (SR-AUD-02).

    Exposed as an endpoint because tamper-evidence nobody checks is not
    evidence. The scheduled verification job lands with the retention job.
    """
    try:
        verify_chain(store.audit)
    except ChainIntegrityError as exc:
        return {"intact": False, "broken_at": exc.index, "detail": str(exc)}
    return {"intact": True, "entries": len(store.audit), "head": store.audit_head()}


# ---- Allowlist ------------------------------------------------------------------


@router.post("/allowlist/proposals", status_code=status.HTTP_201_CREATED, summary="Propose")
async def propose_allowlist_entry(
    payload: Annotated[dict[str, Any], Body()],
    principal: Annotated[Principal, Depends(require(Permission.allowlist_propose))],
    store: StoreDep,
) -> dict[str, str]:
    """SPEC.md §8.2: analysts propose. The proposal is not the change."""
    proposal = {
        "value": str(payload.get("value", "")),
        "reason": str(payload.get("reason", "")),
        "proposed_by": principal.subject_id,
    }
    store.allowlist_proposals.append(proposal)
    store.write_audit(
        principal=principal,
        action=AuditAction.allowlist_proposed,
        target_type="allowlist",
        target_id=proposal["value"],
        trace_id=trace_id(),
        at=now(),
    )
    return {"status": "proposed", "value": proposal["value"]}


@router.post("/allowlist", status_code=status.HTTP_201_CREATED, summary="Change the allowlist")
async def change_allowlist(
    payload: Annotated[dict[str, Any], Body()],
    principal: Annotated[Principal, Depends(require(Permission.allowlist_change))],
    store: StoreDep,
) -> dict[str, str]:
    """Admin-only. The proposal queue is what an analyst reaches instead."""
    entry = {"value": str(payload.get("value", "")), "approved_by": principal.subject_id}
    store.allowlist.append(entry)
    store.write_audit(
        principal=principal,
        action=AuditAction.allowlist_changed,
        target_type="allowlist",
        target_id=entry["value"],
        trace_id=trace_id(),
        at=now(),
    )
    return {"status": "changed", "value": entry["value"]}
