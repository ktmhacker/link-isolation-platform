"""The RBAC matrix — the single place an authorisation question is answered.

SR-ID-07 (*no request may carry its own role or scope*) and SR-ID-04/08 (*machine
tokens may not hold approval or admin scopes, and may never widen*) are only
enforceable if there is one decision point. This module is it. Endpoints declare
the :class:`Permission` they need; :func:`principal_allows` says yes or no. No
route re-derives that answer, and nothing reads a role off the request.

Two properties matter more than the specific grants below, and both are asserted
by the matrix suite rather than trusted:

*The matrix is total.* Every (role, permission) pair has an explicit answer.
A permission added without a matrix row fails the suite instead of silently
defaulting to deny — a default-deny that nobody notices is how an endpoint ends
up unreachable for the role that needs it, and a default-allow is how it ends up
reachable by everyone.

*Machine tokens are strictly weaker than the humans who issue them.* The scope
ceiling in :data:`MACHINE_TOKEN_FORBIDDEN_PERMISSIONS` is applied at issuance and
again at every request, because a token minted before a permission was
reclassified must not keep it.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Final

__all__ = [
    "MACHINE_TOKEN_FORBIDDEN_PERMISSIONS",
    "ROLE_PERMISSIONS",
    "Permission",
    "Principal",
    "PrincipalKind",
    "Role",
    "ScopeError",
    "narrow_scopes",
    "permissions_for_role",
    "principal_allows",
]


class Role(enum.StrEnum):
    """The four roles in SPEC.md §6. Stored server-side, never client-supplied."""

    user = "user"
    analyst = "analyst"
    admin = "admin"
    integration = "integration"


class Permission(enum.StrEnum):
    """A single authorisable capability.

    Named for the action, not the endpoint, so that two routes serving the same
    capability cannot drift apart in what they require.
    """

    # Session and self-service.
    session_read_self = "session.read_self"
    session_logout = "session.logout"

    # Submissions and verdicts (the M3 surface; the matrix is defined now so the
    # roles do not have to be revisited when the endpoints land).
    submission_create = "submission.create"
    verdict_read = "verdict.read"

    # Analyst workflow. `ioc.approve` is an approval scope in the SR-ID-04 sense.
    ioc_approve = "ioc.approve"
    ioc_revoke = "ioc.revoke"
    #: SPEC.md §8.2 gives `analyst` *propose* on allowlist management and reserves
    #: the change itself for `admin`. They are two permissions because they are
    #: two different powers: the allowlist is what stops a verdict from blocking a
    #: legitimate domain org-wide (§7.3), so an analyst who could edit it directly
    #: could unblock the one domain an incident is about, alone and unreviewed.
    allowlist_propose = "allowlist.propose"
    allowlist_change = "allowlist.change"

    # Device attribution (M2 stage 2).
    device_enroll = "device.enroll"
    device_read = "device.read"
    device_timeline_read = "device.timeline.read"

    # Machine credentials.
    # Each line below is suppressed for S105: these are permission names, not
    # credentials. The rule fires on the substring "token" in the value.
    token_issue = "token.issue"  # noqa: S105
    token_revoke = "token.revoke"  # noqa: S105
    token_list = "token.list"  # noqa: S105

    # Administration.
    role_assign = "role.assign"
    audit_read = "audit.read"
    config_change = "config.change"


#: Permissions a machine token may never carry, whatever its issuer holds.
#:
#: SR-ID-04 names approval and admin scopes. "Admin" is read broadly here: the
#: power to change who can do what (`role_assign`, `config_change`), to mint or
#: revoke further credentials (`token_*`), or to enrol a device — every one of
#: which would let a leaked integration token bootstrap a durable foothold.
#: Read access to the audit log is included because a machine identity that can
#: read the audit trail can find out exactly what its own theft has already been
#: attributed to.
MACHINE_TOKEN_FORBIDDEN_PERMISSIONS: Final[frozenset[Permission]] = frozenset(
    {
        Permission.ioc_approve,
        Permission.ioc_revoke,
        Permission.allowlist_propose,
        Permission.allowlist_change,
        Permission.role_assign,
        Permission.config_change,
        Permission.token_issue,
        Permission.token_revoke,
        Permission.token_list,
        Permission.device_enroll,
        Permission.audit_read,
    }
)


#: The matrix. Every role maps to the exact set it holds — written out in full
#: rather than by inheritance, because `analyst = user + extras` reads well right
#: up until someone narrows `user` and silently narrows `analyst` with it.
ROLE_PERMISSIONS: Final[dict[Role, frozenset[Permission]]] = {
    Role.user: frozenset(
        {
            Permission.session_read_self,
            Permission.session_logout,
            Permission.submission_create,
            Permission.verdict_read,
        }
    ),
    Role.analyst: frozenset(
        {
            Permission.session_read_self,
            Permission.session_logout,
            Permission.submission_create,
            Permission.verdict_read,
            Permission.ioc_approve,
            Permission.ioc_revoke,
            Permission.allowlist_propose,
            Permission.device_read,
            Permission.device_timeline_read,
        }
    ),
    Role.admin: frozenset(Permission),
    # `integration` is the role a machine token authenticates as. It is
    # deliberately the narrowest useful set: submit work, read the answer.
    Role.integration: frozenset(
        {
            Permission.session_read_self,
            Permission.submission_create,
            Permission.verdict_read,
        }
    ),
}


class PrincipalKind(enum.StrEnum):
    """How the caller proved who they are. Recorded on every audit entry."""

    human_oidc = "human_oidc"
    human_local = "human_local"
    machine_token = "machine_token"  # noqa: S105


class ScopeError(ValueError):
    """A scope set was rejected at issuance. Never surfaced to the client verbatim."""


@dataclass(frozen=True, slots=True)
class Principal:
    """The authenticated caller, resolved server-side.

    Constructed only by the authentication layer from server-side state. There is
    deliberately no way to build one from request-supplied fields: SR-ID-07 is a
    property of the type, not a check somebody remembered to write.
    """

    subject_id: str
    kind: PrincipalKind
    role: Role
    #: Present only for :attr:`PrincipalKind.machine_token`. A machine token
    #: holds a *subset* of its role's permissions, fixed at issue time.
    scopes: frozenset[Permission] | None = None
    device_id: str | None = None
    logon_session_id: str | None = None
    token_id: str | None = None

    @property
    def is_machine(self) -> bool:
        return self.kind is PrincipalKind.machine_token


def permissions_for_role(role: Role) -> frozenset[Permission]:
    """Every permission a role holds. Raises for an unmapped role, by design."""
    try:
        return ROLE_PERMISSIONS[role]
    except KeyError as exc:  # pragma: no cover - unreachable while the suite is green
        raise KeyError(
            f"role {role!r} has no row in ROLE_PERMISSIONS. A role without an "
            "explicit matrix row must fail closed and loudly, not default to deny."
        ) from exc


def principal_allows(principal: Principal, permission: Permission) -> bool:
    """The one authorisation decision in the system.

    A machine token must clear three gates, not one: its role must hold the
    permission, its own scope set must include it, and the permission must not be
    on the machine-token denylist. The third is re-checked here rather than
    trusted from issuance, so that reclassifying a permission as approval-only
    immediately disarms every token already in the wild.
    """
    if permission not in permissions_for_role(principal.role):
        return False

    if not principal.is_machine:
        return True

    if permission in MACHINE_TOKEN_FORBIDDEN_PERMISSIONS:
        return False

    scopes = principal.scopes
    if scopes is None:
        # A machine principal with no scope set holds nothing. Treating "unset"
        # as "all" is the single most dangerous default available here.
        return False
    return permission in scopes


def narrow_scopes(requested: frozenset[Permission], issuer_role: Role) -> frozenset[Permission]:
    """Validate a requested machine-token scope set at issuance (SR-ID-04, SR-ID-08).

    Returns the scope set to persist, or raises :class:`ScopeError`. It never
    silently drops a forbidden scope: a caller who asked for approval rights and
    got a working token back would reasonably conclude the token has them.
    """
    if not requested:
        raise ScopeError("a machine token must carry at least one scope")

    forbidden = requested & MACHINE_TOKEN_FORBIDDEN_PERMISSIONS
    if forbidden:
        raise ScopeError(
            "machine tokens may not hold approval or administrative scopes: "
            + ", ".join(sorted(p.value for p in forbidden))
        )

    # SR-ID-08: non-widening. The ceiling is the *integration* role, not the
    # issuer's own role — an admin issuing a token must not be able to mint a
    # machine identity more capable than a machine identity is allowed to be.
    ceiling = permissions_for_role(Role.integration)
    issuer_held = permissions_for_role(issuer_role)

    beyond_ceiling = requested - ceiling
    if beyond_ceiling:
        raise ScopeError(
            "scopes exceed what a machine identity may hold: "
            + ", ".join(sorted(p.value for p in beyond_ceiling))
        )

    beyond_issuer = requested - issuer_held
    if beyond_issuer:
        raise ScopeError(
            "a token cannot grant more than its issuer holds: "
            + ", ".join(sorted(p.value for p in beyond_issuer))
        )

    return frozenset(requested)
