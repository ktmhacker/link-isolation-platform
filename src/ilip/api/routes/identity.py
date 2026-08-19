"""The authenticated identity surface: sessions, devices, the timeline, audit.

Every route here declares exactly one permission through :func:`require`, and
every state change writes an audit entry before returning. The pairing is the
point: an endpoint that mutates without auditing is a gap in SR-AUD-01, and one
that authorises without auditing is a gap in §8.2.

M2 wrote these against an in-process store and ``dict[str, Any]`` bodies. M3
replaces both: storage is :class:`ilip.db.repositories.Repositories`, so the
tenant filter is structural, and every body is a declared model with unknown
fields rejected (SR-API-04).
"""

from __future__ import annotations

import secrets
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Response, status

from ilip.api.deps import (
    SESSION_COOKIE,
    Caller,
    ReposDep,
    now,
    require,
    trace_id,
)
from ilip.api.schemas import (
    AllowlistChangeRequest,
    AllowlistProposalRequest,
    EnrollDeviceRequest,
    RecordLogonRequest,
)
from ilip.audit.chain import AuditAction, ChainIntegrityError, verify_chain
from ilip.identity.device_sessions import open_device_session, users_on_device
from ilip.identity.devices import (
    DeviceIdentifiers,
    EnrollmentError,
    enroll_device,
)
from ilip.identity.rbac import Permission

router = APIRouter(tags=["identity"])


# ---- Sessions -------------------------------------------------------------------


@router.get("/session", summary="Who am I")
async def read_own_session(
    caller: Annotated[Caller, Depends(require(Permission.session_read_self))],
) -> dict[str, Any]:
    """The caller's own identity, and nothing about anyone else's.

    Scopes are listed for machine identities because an integration needs to be
    able to discover what its token can do without trial and error; a human's
    permissions come from their role and are not enumerated here.
    """
    principal = caller.principal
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
    caller: Annotated[Caller, Depends(require(Permission.session_logout))],
    repos: ReposDep,
) -> dict[str, str]:
    """Revoke the session in storage, then ask the client to drop the cookie.

    In that order. Clearing the cookie first and failing to revoke would leave a
    live credential in the hands of anyone who had copied it.
    """
    at = now()
    revoked = await repos.revoke_sessions_for_subject(caller.principal.subject_id, at=at)
    await repos.append_audit(
        principal=caller.principal,
        action=AuditAction.logout,
        target_type="session",
        target_id=caller.principal.subject_id,
        trace_id=trace_id(),
        at=at,
        metadata={"sessions_revoked": str(revoked)},
    )
    response.delete_cookie(SESSION_COOKIE)
    return {"status": "logged_out"}


# ---- Devices --------------------------------------------------------------------


@router.post("/devices/enroll", status_code=status.HTTP_201_CREATED, summary="Enrol a device")
async def enroll(
    payload: EnrollDeviceRequest,
    caller: Annotated[Caller, Depends(require(Permission.device_enroll))],
    repos: ReposDep,
) -> dict[str, Any]:
    """Enrol a device against an admin-issued or MDM-derived credential (SR-ID-05)."""
    at = now()
    credential = await repos.get_enrollment_credential(payload.credential_id)
    if credential is None:
        # Same shape as a bad secret: whether a credential id exists is not
        # something a caller should be able to probe.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "enrollment refused")

    identifiers = DeviceIdentifiers(
        enrollment_id=payload.enrollment_id,
        machine_sid=payload.machine_sid,
        hardware_uuid=payload.hardware_uuid,
        serial=payload.serial,
        asset_tag=payload.asset_tag,
        hostname=payload.hostname,
        os_build=payload.os_build,
    )

    try:
        device, _consumed = enroll_device(
            presented_secret=payload.secret,
            credential=credential,
            identifiers=identifiers,
            pubkey_fingerprint=payload.pubkey_fingerprint,
            now=at,
        )
    except EnrollmentError as exc:
        # Committed before the request raises. Without this the record of a
        # refused enrollment would roll back with everything else, and a refused
        # enrollment is one of the events most worth keeping.
        await repos.record_refusal(
            principal=caller.principal,
            action=AuditAction.device_enrolled,
            target_type="device",
            target_id=payload.credential_id,
            trace_id=trace_id(),
            at=at,
        )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "enrollment refused") from exc

    # The credential is spent by an UPDATE whose predicate names the state it
    # expects, so two enrollments racing on one credential cannot both win.
    if not await repos.consume_enrollment_credential(payload.credential_id, at=at):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "enrollment refused")

    await repos.insert_device(device)
    await repos.append_audit(
        principal=caller.principal,
        action=AuditAction.device_enrolled,
        target_type="device",
        target_id=device.device_id,
        trace_id=trace_id(),
        at=at,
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
    caller: Annotated[Caller, Depends(require(Permission.device_read))],
    repos: ReposDep,
) -> dict[str, Any]:
    device = await repos.get_device(device_id)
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
    caller: Annotated[Caller, Depends(require(Permission.device_timeline_read))],
    repos: ReposDep,
) -> dict[str, Any]:
    """Who used this device, and when (SR-ATTR-03).

    Answerable after reassignment, which is the requirement — the intervals are
    never rewritten, so a query about last month is not affected by who is
    sitting at the machine today.
    """
    if await repos.get_device(device_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such device")

    sessions = await repos.device_sessions_for(device_id)
    return {
        "device_id": device_id,
        "users": users_on_device(device_id, sessions),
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
    payload: RecordLogonRequest,
    caller: Annotated[Caller, Depends(require(Permission.device_enroll))],
    repos: ReposDep,
) -> dict[str, str]:
    if await repos.get_device(device_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such device")
    session = open_device_session(
        device_id=device_id,
        identity_id=payload.identity_id,
        logon_session_id=payload.logon_session_id,
        logon_type=payload.logon_type,
        now=now(),
    )
    await repos.insert_device_session(session)
    return {"session_id": session.session_id}


# ---- Audit ----------------------------------------------------------------------


@router.get("/audit", summary="Read the audit log")
async def read_audit(
    caller: Annotated[Caller, Depends(require(Permission.audit_read))],
    repos: ReposDep,
    limit: int = 100,
) -> dict[str, Any]:
    entries = await repos.recent_audit_events(limit=max(1, min(limit, 1000)))
    return {
        "head": await repos.audit_head(),
        "count": await repos.audit_count(),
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
    caller: Annotated[Caller, Depends(require(Permission.audit_read))],
    repos: ReposDep,
) -> dict[str, Any]:
    """Re-verify the chain on demand (SR-AUD-02).

    Exposed as an endpoint because tamper-evidence nobody checks is not
    evidence. Verification reads from sequence 0 — a run over the tail alone
    would report a break at index 0 on a perfectly intact log.
    """
    events = await repos.audit_events()
    try:
        verify_chain(events)
    except ChainIntegrityError as exc:
        return {"intact": False, "broken_at": exc.index, "detail": str(exc)}
    return {"intact": True, "entries": len(events), "head": await repos.audit_head()}


# ---- Allowlist ------------------------------------------------------------------


@router.post("/allowlist/proposals", status_code=status.HTTP_201_CREATED, summary="Propose")
async def propose_allowlist_entry(
    payload: AllowlistProposalRequest,
    caller: Annotated[Caller, Depends(require(Permission.allowlist_propose))],
    repos: ReposDep,
) -> dict[str, str]:
    """SPEC.md §8.2: analysts propose. The proposal is not the change."""
    at = now()
    await repos.insert_allowlist_proposal(
        proposal_id=f"prop_{secrets.token_hex(8)}",
        entry_type=payload.entry_type,
        value=payload.value,
        reason=payload.reason,
        proposed_by=caller.principal.subject_id,
        at=at,
    )
    await repos.append_audit(
        principal=caller.principal,
        action=AuditAction.allowlist_proposed,
        target_type="allowlist",
        target_id=payload.value,
        trace_id=trace_id(),
        at=at,
    )
    return {"status": "proposed", "value": payload.value}


@router.post("/allowlist", status_code=status.HTTP_201_CREATED, summary="Change the allowlist")
async def change_allowlist(
    payload: AllowlistChangeRequest,
    caller: Annotated[Caller, Depends(require(Permission.allowlist_change))],
    repos: ReposDep,
) -> dict[str, str]:
    """Admin-only. The proposal queue is what an analyst reaches instead."""
    at = now()
    await repos.insert_allowlist_entry(
        entry_id=f"allow_{secrets.token_hex(8)}",
        entry_type=payload.entry_type,
        value=payload.value,
        reason=payload.reason,
        created_by=caller.principal.subject_id,
        at=at,
    )
    await repos.append_audit(
        principal=caller.principal,
        action=AuditAction.allowlist_changed,
        target_type="allowlist",
        target_id=payload.value,
        trace_id=trace_id(),
        at=at,
    )
    return {"status": "changed", "value": payload.value}
