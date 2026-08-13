"""The authorisation matrix — SR-ID-04, SR-ID-07, SR-ID-08.

M2 done-when: *the full authorisation matrix suite, including negative tests per
endpoint per role, is green.*

The matrix is asserted exhaustively rather than by sampling. Every (role,
permission) pair is checked in both directions: the roles that hold it get an
allow, and **every other role gets an explicit deny**. A permissions test that
only checks the happy path proves that the people who should get in can get in,
which is not the property anyone is worried about.

The expected grants below are written out independently of
:data:`ilip.identity.rbac.ROLE_PERMISSIONS` on purpose. Deriving them from the
implementation would produce a test that agrees with whatever the code says,
including a typo that hands `role.assign` to `user`.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.identity.rbac import (
    MACHINE_TOKEN_FORBIDDEN_PERMISSIONS,
    ROLE_PERMISSIONS,
    Permission,
    Principal,
    PrincipalKind,
    Role,
    ScopeError,
    narrow_scopes,
    permissions_for_role,
    principal_allows,
)

pytestmark = pytest.mark.security

P = Permission
R = Role

#: The authorisation matrix, restated by hand. If this disagrees with the
#: implementation, one of the two is wrong and the suite says so.
EXPECTED_GRANTS: dict[Role, set[Permission]] = {
    R.user: {
        P.session_read_self,
        P.session_logout,
        P.submission_create,
        P.verdict_read,
    },
    R.analyst: {
        P.session_read_self,
        P.session_logout,
        P.submission_create,
        P.verdict_read,
        P.ioc_approve,
        P.ioc_revoke,
        P.allowlist_propose,
        P.device_read,
        P.device_timeline_read,
    },
    R.admin: set(P),
    R.integration: {
        P.session_read_self,
        P.submission_create,
        P.verdict_read,
    },
}

#: Capabilities every authenticated principal holds, machine identities included.
#: Being universal is what makes them baseline, not an oversight — submitting a
#: URL and reading the verdict is the entire point of the platform, and a role
#: that could do neither would have nothing to log in for.
BASELINE_PERMISSIONS: set[Permission] = {
    P.session_read_self,
    P.submission_create,
    P.verdict_read,
}

ALL_PAIRS = [(role, perm) for role in Role for perm in Permission]


def human(role: Role) -> Principal:
    return Principal(
        subject_id=f"user-{role.value}",
        kind=PrincipalKind.human_oidc,
        role=role,
    )


class TestTheMatrixIsTotal:
    """A permission with no considered answer is the bug this class prevents."""

    def test_every_role_has_a_row(self) -> None:
        assert set(ROLE_PERMISSIONS) == set(Role)

    def test_expected_grants_covers_every_role(self) -> None:
        assert set(EXPECTED_GRANTS) == set(Role)

    def test_implementation_matches_the_hand_written_matrix(self) -> None:
        for role in Role:
            assert set(permissions_for_role(role)) == EXPECTED_GRANTS[role], (
                f"ROLE_PERMISSIONS[{role.value}] has drifted from the matrix "
                "declared in this test"
            )


class TestEveryRoleAgainstEveryPermission:
    """The exhaustive sweep — both directions, no sampling."""

    @pytest.mark.parametrize(("role", "permission"), ALL_PAIRS)
    def test_grant_or_deny_matches_the_matrix(self, role: Role, permission: Permission) -> None:
        expected = permission in EXPECTED_GRANTS[role]
        actual = principal_allows(human(role), permission)
        verb = "should hold" if expected else "must NOT hold"
        assert actual is expected, (
            f"{role.value} {verb} {permission.value}, but principal_allows returned {actual}"
        )

    @pytest.mark.parametrize(
        "permission", [p for p in Permission if p not in BASELINE_PERMISSIONS]
    )
    def test_non_baseline_permissions_are_denied_to_someone(
        self, permission: Permission
    ) -> None:
        """Anything outside the baseline must actually discriminate.

        `admin` holds everything by design, so this asks whether some *non-admin*
        role is denied. A non-baseline permission granted to all four roles is
        either misclassified or a role has quietly been given too much — either
        way it looks like a control while enforcing nothing.
        """
        non_admin = [r for r in Role if r is not Role.admin]
        denied = [r for r in non_admin if not principal_allows(human(r), permission)]
        assert denied, (
            f"{permission.value} is granted to every role but is not declared "
            "as a baseline permission."
        )

    @pytest.mark.parametrize("permission", sorted(BASELINE_PERMISSIONS))
    def test_baseline_permissions_really_are_universal(self, permission: Permission) -> None:
        """The other half: a baseline permission must be held by every role.

        Declaring something baseline and then denying it to `user` would make the
        exemption above hide a real regression.
        """
        for role in Role:
            assert principal_allows(human(role), permission) is True, (
                f"{permission.value} is declared baseline but {role.value} lacks it"
            )


class TestPrivilegedPermissionsAreAdminOnly:
    """SR-ID-07: role assignment is admin-only. The rest travel with it."""

    @pytest.mark.parametrize(
        "permission",
        [P.role_assign, P.config_change, P.audit_read, P.token_issue, P.token_revoke],
    )
    def test_only_admin_holds_it(self, permission: Permission) -> None:
        holders = {r for r in Role if principal_allows(human(r), permission)}
        assert holders == {Role.admin}, (
            f"{permission.value} must be admin-only; also held by "
            f"{sorted(r.value for r in holders - {Role.admin})}"
        )

    def test_analyst_may_propose_an_allowlist_change_but_not_make_one(self) -> None:
        """SPEC.md §8.2 gives analyst `propose` on allowlist management, not `✓`.

        The distinction is the whole control. An analyst investigating an
        incident is exactly the person with a motive to allowlist the domain
        under investigation, and exactly the person who should not be able to do
        it without a second pair of eyes.
        """
        analyst = human(R.analyst)
        assert principal_allows(analyst, P.allowlist_propose) is True
        assert principal_allows(analyst, P.allowlist_change) is False

    def test_only_admin_can_change_the_allowlist(self) -> None:
        holders = {r for r in Role if principal_allows(human(r), P.allowlist_change)}
        assert holders == {Role.admin}

    def test_proposing_is_not_open_to_everyone_either(self) -> None:
        """A propose right held by `user` would make the review queue an
        unauthenticated-adjacent input; §8.2 gives it to analyst and admin only."""
        assert principal_allows(human(R.user), P.allowlist_propose) is False
        assert principal_allows(human(R.integration), P.allowlist_propose) is False

    def test_no_role_below_analyst_can_approve_an_ioc(self) -> None:
        assert not principal_allows(human(R.user), P.ioc_approve)
        assert not principal_allows(human(R.integration), P.ioc_approve)
        assert principal_allows(human(R.analyst), P.ioc_approve)


class TestMachineTokensAreStrictlyWeaker:
    """SR-ID-04 and SR-ID-08, enforced at the request, not only at issuance."""

    def machine(self, scopes: set[Permission]) -> Principal:
        return Principal(
            subject_id="svc-ingest",
            kind=PrincipalKind.machine_token,
            role=Role.integration,
            scopes=frozenset(scopes),
            token_id="tok-1",
        )

    @pytest.mark.parametrize("permission", sorted(MACHINE_TOKEN_FORBIDDEN_PERMISSIONS))
    def test_forbidden_permission_is_denied_even_if_the_scope_set_contains_it(
        self, permission: Permission
    ) -> None:
        """The denylist is re-applied per request.

        A token minted before a permission was reclassified as approval-only
        must lose it immediately, without anyone having to hunt down and revoke
        every token already issued.
        """
        smuggled = self.machine({permission})
        assert principal_allows(smuggled, permission) is False

    def test_a_machine_principal_with_no_scopes_holds_nothing(self) -> None:
        naked = Principal(
            subject_id="svc",
            kind=PrincipalKind.machine_token,
            role=Role.integration,
            scopes=None,
        )
        for permission in Permission:
            assert principal_allows(naked, permission) is False, (
                f"unset scopes granted {permission.value}; 'unset' must never be read as 'all'"
            )

    def test_scopes_cannot_exceed_the_role(self) -> None:
        over = self.machine({P.submission_create, P.audit_read})
        assert principal_allows(over, P.submission_create) is True
        assert principal_allows(over, P.audit_read) is False

    def test_scope_subset_is_honoured(self) -> None:
        narrow = self.machine({P.verdict_read})
        assert principal_allows(narrow, P.verdict_read) is True
        assert principal_allows(narrow, P.submission_create) is False


class TestIssuanceRejectsWideningScopes:
    """SR-ID-08 at the point of minting."""

    def test_empty_scope_set_is_rejected(self) -> None:
        with pytest.raises(ScopeError, match="at least one scope"):
            narrow_scopes(frozenset(), Role.admin)

    @pytest.mark.parametrize("permission", sorted(MACHINE_TOKEN_FORBIDDEN_PERMISSIONS))
    def test_forbidden_scopes_are_rejected_loudly(self, permission: Permission) -> None:
        """Not silently dropped.

        A caller who asks for approval rights and gets a working token back will
        reasonably assume the token has them.
        """
        with pytest.raises(ScopeError):
            narrow_scopes(frozenset({P.submission_create, permission}), Role.admin)

    def test_an_admin_cannot_mint_a_token_wider_than_a_machine_may_be(self) -> None:
        with pytest.raises(ScopeError, match="may hold"):
            narrow_scopes(frozenset({P.device_read}), Role.admin)

    def test_the_machine_ceiling_binds_before_the_issuer_check(self) -> None:
        """The ceiling is the stricter of the two constraints, deliberately.

        Every human role holds a superset of what a machine identity may hold, so
        the issuer check in `narrow_scopes` can never be the binding one today.
        It stays in place because that is a property of the current matrix, not a
        guarantee — widen `integration` and the issuer check starts mattering.
        """
        machine_ceiling = permissions_for_role(Role.integration)
        for role in (Role.user, Role.analyst, Role.admin):
            assert machine_ceiling <= permissions_for_role(role), (
                f"{role.value} no longer holds everything a machine may hold; "
                "the issuer check in narrow_scopes is now load-bearing"
            )

        with pytest.raises(ScopeError, match="may hold"):
            narrow_scopes(frozenset({P.device_read}), Role.user)

    def test_a_valid_scope_set_round_trips(self) -> None:
        granted = narrow_scopes(frozenset({P.submission_create, P.verdict_read}), Role.admin)
        assert granted == {P.submission_create, P.verdict_read}


class TestPrincipalCarriesAttribution:
    """SR-ATTR-01 needs these fields present on the principal from the start."""

    def test_principal_is_immutable(self) -> None:
        p = human(R.analyst)
        with pytest.raises((AttributeError, TypeError)):
            p.role = Role.admin  # type: ignore[misc]

    def test_machine_principal_reports_itself_as_machine(self) -> None:
        p = Principal(
            subject_id="svc",
            kind=PrincipalKind.machine_token,
            role=Role.integration,
            scopes=frozenset({P.verdict_read}),
        )
        assert p.is_machine is True
        assert human(R.admin).is_machine is False

    def test_attribution_fields_survive_construction(self) -> None:
        p = Principal(
            subject_id="u-1",
            kind=PrincipalKind.human_local,
            role=Role.analyst,
            device_id="dev-9",
            logon_session_id="logon-3",
        )
        assert (p.device_id, p.logon_session_id) == ("dev-9", "logon-3")


def test_no_permission_is_orphaned_from_every_role() -> None:
    """Every permission is held by at least one non-admin role, or is admin-only
    on purpose. This catches a permission defined and then forgotten."""
    admin_only = {
        P.role_assign,
        P.config_change,
        P.audit_read,
        P.token_issue,
        P.token_revoke,
        P.token_list,
        P.device_enroll,
        # SPEC.md §8.2: analyst proposes, admin disposes.
        P.allowlist_change,
    }
    for permission in Permission:
        holders = {r for r in Role if permission in EXPECTED_GRANTS[r]}
        assert holders, f"{permission.value} is held by no role at all"
        if holders == {Role.admin}:
            assert permission in admin_only, (
                f"{permission.value} is admin-only but not listed as deliberately "
                "so — confirm that is intended and add it to the list"
            )


def test_matrix_has_no_timing_dependency() -> None:
    """Authorisation must not depend on wall-clock state; expiry is checked in
    the token layer, not here. Guards against someone adding a time-based grant."""
    before = {(r, p): principal_allows(human(r), p) for r in Role for p in Permission}
    _ = dt.datetime.now(dt.UTC)
    after = {(r, p): principal_allows(human(r), p) for r in Role for p in Permission}
    assert before == after
