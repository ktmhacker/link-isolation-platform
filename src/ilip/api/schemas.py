"""Explicit request and response models — SR-API-04.

**Every request body is a declared model with ``extra="forbid"``.** Two
different attacks are closed by that one line.

*Mass assignment.* A model that accepts whatever it is given, and a handler that
passes it on, lets a submitter set ``tenant_id``, ``identity_id``, ``role`` or
``status`` — fields the server owns. :data:`SERVER_OWNED_FIELDS` names them, and
``tests/unit/api/test_sr_api_04_request_models.py`` fails if any request model
ever declares one. That is a stronger guarantee than reviewing handlers, because
the handler that gets it wrong is the one written next year.

*Silent misinterpretation.* Rejecting unknown fields also means a client that
misspells ``idempotency_key`` is told so, instead of having its retry protection
quietly not exist. A permissive parser turns a client bug into a server-side
duplicate detonation.

The M2 routes took ``dict[str, Any]`` bodies. They are models here too: the
requirement is about the API's request surface, not about the endpoints that
happened to arrive with it.
"""

from __future__ import annotations

from typing import Annotated, Final

from pydantic import BaseModel, ConfigDict, Field

from ilip.identity.device_sessions import LogonType
from ilip.intake.submissions import SubmissionSource

__all__ = [
    "DECLARED_EXEMPTIONS",
    "SERVER_OWNED_FIELDS",
    "AllowlistChangeRequest",
    "AllowlistProposalRequest",
    "EnrollDeviceRequest",
    "RecordLogonRequest",
    "StrictModel",
    "SubmissionCreateRequest",
]

#: Fields the server decides *about the caller*. A request model declaring one
#: of these would be offering the client a say in its own authorisation or
#: attribution.
SERVER_OWNED_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "tenant_id",
        "identity_id",
        "subject_id",
        "role",
        "roles",
        "scopes",
        "status",
        "trace_id",
        "created_at",
        "submission_id",
        "dedup_of",
        "verdict",
        "confidence",
        "actor_id",
        "actor_type",
    }
)


#: The one place a field on :data:`SERVER_OWNED_FIELDS` is allowed on a request
#: model, with the reason.
#:
#: ``RecordLogonRequest.identity_id`` names *the person who logged on*, reported
#: by an enrolled endpoint agent that is not that person. It is a subject being
#: described, not the caller claiming an identity for themselves — the caller's
#: own identity still comes from their credential, and the route still requires
#: `device.enroll` to be allowed to report anything at all.
#:
#: This exists as data rather than as a judgement call in a review, because the
#: reasoning above is exactly the reasoning that will be reused, incorrectly, on
#: the next model. An exemption anyone can add silently is not a control.
DECLARED_EXEMPTIONS: Final[dict[str, frozenset[str]]] = {
    "RecordLogonRequest": frozenset({"identity_id"}),
}


class StrictModel(BaseModel):
    """The base every request model uses.

    ``extra="forbid"`` is the control. ``str_strip_whitespace`` is hygiene: a
    trailing newline from a shell heredoc should not become a different URL, and
    a value that is only whitespace should fail the length check rather than
    pass it.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        # No coercion from arbitrary objects; the body is JSON and stays JSON.
        from_attributes=False,
    )


class SubmissionCreateRequest(StrictModel):
    """``POST /v1/submissions``.

    Note what is *not* here: no identity, no tenant, no trace id the server will
    use, no status. Who submitted comes from the credential
    (:class:`ilip.identity.rbac.Principal`); which device comes from the
    session or the device credential.
    """

    #: The length cap is enforced again in `ilip.intake.urls.canonicalise`
    #: against the configured maximum. This bound is the schema's own — it stops
    #: a megabyte of text reaching the canonicaliser at all.
    url: Annotated[str, Field(min_length=1, max_length=8192)]
    source: SubmissionSource = SubmissionSource.extension
    #: The client's own correlation id, recorded and never adopted. See
    #: `Settings.trust_inbound_trace_header`.
    client_trace_id: Annotated[str | None, Field(default=None, max_length=128)] = None


class EnrollDeviceRequest(StrictModel):
    """``POST /devices/enroll``."""

    credential_id: Annotated[str, Field(min_length=1, max_length=128)]
    secret: Annotated[str, Field(min_length=1, max_length=512)]
    pubkey_fingerprint: Annotated[str, Field(min_length=1, max_length=128)]
    enrollment_id: Annotated[str | None, Field(default=None, max_length=128)] = None
    machine_sid: Annotated[str | None, Field(default=None, max_length=184)] = None
    hardware_uuid: Annotated[str | None, Field(default=None, max_length=64)] = None
    serial: Annotated[str | None, Field(default=None, max_length=128)] = None
    asset_tag: Annotated[str | None, Field(default=None, max_length=128)] = None
    #: Display only, and bounded at the DNS limit. It is never identity.
    hostname: Annotated[str | None, Field(default=None, max_length=253)] = None
    os_build: Annotated[str | None, Field(default=None, max_length=128)] = None


class RecordLogonRequest(StrictModel):
    """``POST /devices/{device_id}/sessions``."""

    identity_id: Annotated[str, Field(min_length=1, max_length=256)]
    logon_session_id: Annotated[str, Field(min_length=1, max_length=128)]
    logon_type: LogonType = LogonType.interactive


class AllowlistProposalRequest(StrictModel):
    """``POST /allowlist/proposals`` — an analyst proposes; this is not a change."""

    value: Annotated[str, Field(min_length=1, max_length=512)]
    reason: Annotated[str, Field(min_length=1, max_length=1024)]
    entry_type: Annotated[str, Field(default="domain", max_length=32)] = "domain"


class AllowlistChangeRequest(StrictModel):
    """``POST /allowlist`` — admin only."""

    value: Annotated[str, Field(min_length=1, max_length=512)]
    reason: Annotated[str, Field(min_length=1, max_length=1024)]
    entry_type: Annotated[str, Field(default="domain", max_length=32)] = "domain"


def request_models() -> tuple[type[StrictModel], ...]:
    """Every request model, for the suite that checks them as a class.

    Enumerated by walking :class:`StrictModel`'s subclasses rather than by a
    hand-written list, so a model added without being added here is still
    covered — a checklist you can forget to update is not a control.
    """
    return tuple(_all_subclasses(StrictModel))


def _all_subclasses(base: type[StrictModel]) -> list[type[StrictModel]]:
    found: list[type[StrictModel]] = []
    for subclass in base.__subclasses__():
        found.append(subclass)
        found.extend(_all_subclasses(subclass))
    return found
