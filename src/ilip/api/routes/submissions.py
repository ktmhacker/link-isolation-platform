"""Submission intake — SR-API-01 and SR-API-06…09, SPEC.md §5 steps 3 to 5.

The order of the checks below is the design, not an implementation detail. Each
one is placed where it is because moving it would open something:

1. **Authentication, then authorisation.** SR-API-01: there is no anonymous
   submission path in any profile. The dependency is declared on the route, so
   the endpoint cannot exist without it.
2. **Idempotency replay, before anything is charged.** A client that retries
   after a timeout must get its first answer back — and must not spend rate
   limit doing it, or a network blip turns into a lockout precisely when the
   client is already struggling.
3. **URL validation, before the limiter.** Rejecting a `javascript:` URL should
   not consume the submitter's budget for real work. Malformed input is refused
   for free; that is also why validation is cheap and bounded
   (:mod:`ilip.intake.urls`).
4. **Rate limits, then queue state.** Per-user, per-device and per-tenant first,
   because those are per-caller and cheap; the queue is asked afterwards,
   because it is a network round trip and a shared resource.
5. **Dedup, after the limits.** A caller submitting the same URL a thousand times
   is still a caller submitting a thousand times: dedup saves the *fleet* work,
   not the *caller* their quota. Charging only on cache misses would make the
   rate limit trivially avoidable.
6. **The row, then the job.** The submission is written inside the request's
   transaction and the job is enqueued at the end. If the enqueue fails the
   transaction rolls back, so there is no submission row promising an analysis
   that was never requested.

**Every click is recorded, even when it is not detonated.** Dedup suppresses the
detonation and never the row — twenty people clicking one phishing link produce
twenty attributable submissions and one detonation. Collapsing them would lose
the answer to "who else clicked this", which is the first question an incident
responder asks.

**The client's trace id is recorded, never adopted.** A submitter who chose our
correlation id could file their traffic inside somebody else's investigation, or
collapse every request onto one id and make the log unsearchable. Theirs is
stored on the row so the two systems can be joined; ours is minted here.
"""

from __future__ import annotations

import datetime as dt
import re
import secrets
import time
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status

from ilip.api.deps import (
    Caller,
    ReposDep,
    SettingsDep,
    now,
    require,
    trace_id,
)
from ilip.api.schemas import SubmissionCreateRequest
from ilip.audit.chain import AuditAction
from ilip.identity.rbac import Permission, Principal, Role
from ilip.intake.limits import LimitScope, RateLimiter
from ilip.intake.queue import JobQueue, QueueUnavailable, build_job
from ilip.intake.submissions import (
    IdempotencyRecord,
    Submission,
    SubmissionStatus,
    idempotency_fingerprint,
)
from ilip.intake.urls import UrlRejected, canonicalise

router = APIRouter(prefix="/v1", tags=["submissions"])

#: An idempotency key is an opaque client-chosen token. Bounded and restricted
#: to characters that cannot confuse a log, a header parser or a URL — it is
#: echoed nowhere, but it is stored, and unbounded client-controlled text in a
#: primary key is a bad trade for zero benefit.
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_.:-]{8,128}$")


def get_queue(request: Request) -> JobQueue:
    queue = request.app.state.queue
    if queue is None:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "the submission queue is not available"
        )
    return queue  # type: ignore[no-any-return]


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = request.app.state.rate_limiter
    if limiter is None:
        # Fail closed. A limiter that cannot be consulted cannot say the caller
        # is inside its budget, and "I could not check" must not mean "allow".
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "abuse controls are not available"
        )
    return limiter  # type: ignore[no-any-return]


QueueDep = Annotated[JobQueue, Depends(get_queue)]
RateLimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]


@router.post(
    "/submissions",
    status_code=status.HTTP_201_CREATED,
    summary="Submit a URL for analysis",
)
async def create_submission(
    response: Response,
    payload: SubmissionCreateRequest,
    caller: Annotated[Caller, Depends(require(Permission.submission_create))],
    repos: ReposDep,
    settings: SettingsDep,
    queue: QueueDep,
    limiter: RateLimiterDep,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict[str, Any]:
    principal = caller.principal
    at = now()

    if idempotency_key is not None and not _IDEMPOTENCY_KEY.match(idempotency_key):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed idempotency key")

    # --- 2. Replay ----------------------------------------------------------------
    if idempotency_key is not None:
        replay = await repos.get_idempotency_record(principal.subject_id, idempotency_key)
        if replay is not None and replay.expires_at > at:
            existing = await repos.get_submission(replay.submission_id)
            if existing is not None:
                fingerprint = _fingerprint(payload, principal)
                if fingerprint != replay.request_sha256:
                    # The same key naming a different request. Answering it from
                    # the first would make the key an alias between two
                    # different submissions, which is worse than refusing.
                    raise HTTPException(
                        status.HTTP_409_CONFLICT,
                        "this idempotency key was used for a different request",
                    )
                response.status_code = status.HTTP_200_OK
                return _submission_body(existing, replayed=True)

    # --- 3. Validation ------------------------------------------------------------
    try:
        url = canonicalise(payload.url, max_length=settings.max_url_length)
    except UrlRejected as exc:
        await repos.record_refusal(
            principal=principal,
            action=AuditAction.submission_created,
            target_type="url",
            # The reason, never the URL: the audit log must not become a replay
            # of attacker-controlled text.
            target_id=exc.reason.value,
            trace_id=trace_id(),
            at=at,
        )
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"the submitted URL was rejected: {exc.reason.value}",
        ) from exc

    # --- 4. Rate limits, then queue state ------------------------------------------
    decision = await limiter.check(
        _limit_keys(principal, tenant_id=caller.tenant_id), now=time.time()
    )
    if not decision.allowed:
        await repos.record_refusal(
            principal=principal,
            action=AuditAction.submission_created,
            target_type="rate_limit",
            target_id=decision.scope.value if decision.scope else "unknown",
            trace_id=trace_id(),
            at=at,
        )
        raise _rate_limited(decision.retry_after_seconds or 1, scope=decision.scope)

    try:
        depth = await queue.depth()
        in_flight = await queue.in_flight()
    except QueueUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "the submission queue is not available"
        ) from exc

    if depth >= settings.queue_max_depth:
        raise _backpressure(
            "the analysis queue is full",
            retry_after=_queue_retry_after(depth, settings.queue_max_depth),
        )
    if in_flight >= settings.detonation_concurrency_cap:
        raise _backpressure("the detonation fleet is saturated", retry_after=5)

    # --- 5. Dedup -------------------------------------------------------------------
    window_start = at - dt.timedelta(seconds=settings.dedup_window_seconds)
    original = (
        None
        if settings.dedup_window_seconds == 0
        else await repos.find_dedup_candidate(url.sha256, not_before=window_start)
    )

    # --- 6. The row, then the job ---------------------------------------------------
    # Which *interval* of device use this click falls in, not merely which
    # device. A device is a machine; a device session is a person at that
    # machine at that moment, which is what an investigation needs (SR-ATTR-03).
    device_session_id = None
    if principal.device_id and principal.logon_session_id:
        interval = await repos.find_open_device_session(
            principal.device_id, principal.logon_session_id
        )
        device_session_id = interval.session_id if interval else None

    submission = Submission(
        submission_id=f"sub_{secrets.token_hex(16)}",
        tenant_id=caller.tenant_id,
        identity_id=principal.subject_id,
        trace_id=trace_id(),
        url_raw=url.raw_redacted,
        url_canonical=url.canonical,
        url_sha256=url.sha256,
        source=payload.source,
        status=SubmissionStatus.deduplicated if original else SubmissionStatus.queued,
        created_at=at,
        device_id=principal.device_id,
        device_session_id=device_session_id,
        client_trace_id=payload.client_trace_id,
        dedup_of=original.submission_id if original else None,
    )

    await repos.insert_submission(submission)

    if idempotency_key is not None:
        await repos.insert_idempotency_record(
            _idempotency_record(
                caller=caller,
                key=idempotency_key,
                fingerprint=_fingerprint(payload, principal),
                submission_id=submission.submission_id,
                at=at,
                ttl_seconds=settings.idempotency_ttl_seconds,
            )
        )

    metadata = {
        "url_sha256": url.sha256,
        "source": payload.source.value,
        "deduplicated": "true" if original else "false",
        "userinfo_stripped": "true" if url.had_userinfo else "false",
    }
    await repos.append_audit(
        principal=principal,
        action=AuditAction.submission_created,
        target_type="submission",
        target_id=submission.submission_id,
        trace_id=submission.trace_id,
        at=at,
        metadata=metadata,
    )

    if original is None:
        try:
            await queue.enqueue(
                build_job(
                    submission_id=submission.submission_id,
                    url=url.canonical,
                    trace_id=submission.trace_id,
                )
            )
        except QueueUnavailable as exc:
            # The transaction rolls back with this, so no row is left promising
            # an analysis nothing was ever asked to perform.
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, "the submission queue is not available"
            ) from exc
        return _submission_body(submission)

    response.status_code = status.HTTP_200_OK
    return _submission_body(submission, original=original)


@router.get("/submissions/{submission_id}", summary="Read a submission")
async def read_submission(
    submission_id: str,
    caller: Annotated[Caller, Depends(require(Permission.verdict_read))],
    repos: ReposDep,
) -> dict[str, Any]:
    """Read one submission.

    Tenant isolation comes from the repository; *identity* isolation is here,
    because it is a policy question rather than a storage one. A ``user`` sees
    their own submissions and nothing else — the IDOR in SPEC.md §6.3 is one
    submitter reading another's URL, which is a disclosure of what a colleague
    clicked. Analysts and admins see the tenant's submissions, which is the
    entire point of the role.

    A submission belonging to someone else is a 404, not a 403: 403 confirms the
    id exists, which is most of what an enumerator wanted.
    """
    submission = await repos.get_submission(submission_id)
    if submission is None or not _may_read(caller.principal, submission):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such submission")
    return _submission_body(submission)


def _may_read(principal: Principal, submission: Submission) -> bool:
    if principal.role in (Role.analyst, Role.admin):
        return True
    return submission.identity_id == principal.subject_id


def _limit_keys(principal: Principal, *, tenant_id: str) -> dict[LimitScope, str]:
    """The three rate-limit axes for this caller.

    The device scope is omitted rather than defaulted when the credential has no
    device — a shared ``"unknown"`` key would put every device-less caller into
    one bucket, so the first integration to get busy would rate-limit all the
    others.
    """
    keys = {LimitScope.user: principal.subject_id, LimitScope.tenant: tenant_id}
    if principal.device_id:
        keys[LimitScope.device] = principal.device_id
    return keys


def _fingerprint(payload: SubmissionCreateRequest, principal: Principal) -> str:
    """What makes two requests *the same request* for idempotency purposes.

    Computed from the canonical URL where one is available, so a retry that
    re-encodes a character is still a retry. A URL that failed validation never
    reaches here.
    """
    try:
        canonical = canonicalise(payload.url).canonical
    except UrlRejected:
        canonical = payload.url
    return idempotency_fingerprint(
        url_canonical=canonical, source=payload.source, device_id=principal.device_id
    )


def _idempotency_record(
    *,
    caller: Caller,
    key: str,
    fingerprint: str,
    submission_id: str,
    at: dt.datetime,
    ttl_seconds: int,
) -> IdempotencyRecord:
    return IdempotencyRecord(
        tenant_id=caller.tenant_id,
        subject_id=caller.principal.subject_id,
        key=key,
        request_sha256=fingerprint,
        submission_id=submission_id,
        created_at=at,
        expires_at=at + dt.timedelta(seconds=ttl_seconds),
    )


def _submission_body(
    submission: Submission,
    *,
    original: Submission | None = None,
    replayed: bool = False,
) -> dict[str, Any]:
    """The response. Contains nothing about anyone but the caller's own request."""
    body: dict[str, Any] = {
        "submission_id": submission.submission_id,
        "status": submission.status.value,
        "url": submission.url_canonical,
        "trace_id": submission.trace_id,
        "created_at": submission.created_at.isoformat(),
        "cached": submission.dedup_of is not None,
        "replayed": replayed,
    }
    if original is not None:
        body["cached"] = True
        body["dedup_of"] = original.submission_id
        # SPEC.md §5 step 4: the original detonation's timestamp, so a client
        # can tell "analysed just now" from "analysed fourteen minutes ago".
        body["analysed_at"] = original.created_at.isoformat()
    elif submission.dedup_of is not None:
        body["dedup_of"] = submission.dedup_of
    return body


def _rate_limited(retry_after: int, *, scope: LimitScope | None) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=(
            f"submission rate limit exceeded ({scope.value})"
            if scope
            else "submission rate limit exceeded"
        ),
        headers={"Retry-After": str(retry_after)},
    )


def _backpressure(message: str, *, retry_after: int) -> HTTPException:
    """SR-API-07: 429 with ``Retry-After``, never an unbounded queue."""
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=message,
        headers={"Retry-After": str(retry_after)},
    )


def _queue_retry_after(depth: int, cap: int) -> int:
    """A retry delay that grows with how far past the cap the backlog is.

    A fixed delay makes every rejected client return at the same moment, which
    is the thundering herd the backpressure was trying to avoid. Bounded at two
    minutes: beyond that a client should be told by a human that the platform is
    down, not kept politely waiting.
    """
    overflow = max(1, depth - cap + 1)
    return min(120, 5 * overflow)
