"""The single data-access layer — SR-API-02, SR-API-03.

*Tenant/identity isolation MUST be enforced in a single data-access layer, with
per-endpoint negative authorisation tests.* The per-endpoint half is
``tests/unit/api/test_route_authorization.py``. This file is the other half: the
layer itself.

The isolation tests are **behavioural, not structural**. Asserting that each
method's compiled SQL contains a ``tenant_id`` predicate would pass for a
predicate comparing the column to itself. So the suite seeds two tenants with
deliberately colliding data and asserts that a repository bound to one can see
nothing of the other — which is the property, rather than a proxy for it.
"""

from __future__ import annotations

import datetime as dt
import inspect
from typing import Any

import pytest

from ilip.audit.chain import AuditAction, verify_chain
from ilip.db.repositories import Repositories, find_session_by_hash, find_token_by_key_id
from ilip.identity.devices import DeviceIdentifiers
from ilip.identity.rbac import Permission, Principal, PrincipalKind, Role
from ilip.identity.sessions import hash_session_id
from ilip.intake.submissions import Submission, SubmissionSource, SubmissionStatus
from tests.conftest import (
    run_with_repositories,
    seed_device,
    seed_machine_token,
    seed_user_session,
)

pytestmark = pytest.mark.security

NOW = dt.datetime(2026, 8, 19, 12, 0, tzinfo=dt.UTC)
OTHER = "tenant-other"


def a_submission(
    *, tenant_id: str, submission_id: str, identity_id: str = "alice"
) -> Submission:
    return Submission(
        submission_id=submission_id,
        tenant_id=tenant_id,
        identity_id=identity_id,
        trace_id="trace-1",
        url_raw="https://example.com/a",
        url_canonical="https://example.com/a",
        url_sha256="a" * 64,
        source=SubmissionSource.extension,
        status=SubmissionStatus.queued,
        created_at=NOW,
    )


class TestNothingCrossesATenantBoundary:
    """Two tenants, the same identifiers in both. Neither can see the other."""

    def test_a_device_is_invisible_to_another_tenant(self, api_app: Any) -> None:
        seed_device(api_app, device_id="dev-shared", tenant_id="default")
        seed_device(api_app, device_id="dev-shared-2", tenant_id=OTHER, fingerprint="b" * 64)

        assert run_with_repositories(api_app, lambda r: r.get_device("dev-shared")) is not None
        assert (
            run_with_repositories(
                api_app, lambda r: r.get_device("dev-shared"), tenant_id=OTHER
            )
            is None
        )

    def test_a_device_cannot_be_found_by_fingerprint_across_tenants(self, api_app: Any) -> None:
        """The lookup an authenticating device performs (M4). A fingerprint that
        resolved across tenants would be a cross-tenant login."""
        seed_device(api_app, device_id="dev-1", fingerprint="c" * 64)
        found = run_with_repositories(
            api_app, lambda r: r.get_device_by_fingerprint("c" * 64), tenant_id=OTHER
        )
        assert found is None

    def test_device_resolution_does_not_cross_tenants(self, api_app: Any) -> None:
        """Two organisations can hold machines with the same imaged SID."""
        seed_device(api_app, device_id="dev-a", machine_sid="S-1-5-21-COMMON")
        seed_device(
            api_app,
            device_id="dev-b",
            tenant_id=OTHER,
            machine_sid="S-1-5-21-COMMON",
            fingerprint="d" * 64,
        )

        identifiers = DeviceIdentifiers(machine_sid="S-1-5-21-COMMON")
        mine = run_with_repositories(api_app, lambda r: r.resolve_device(identifiers))
        theirs = run_with_repositories(
            api_app, lambda r: r.resolve_device(identifiers), tenant_id=OTHER
        )
        assert mine is not None and theirs is not None
        assert mine.device_id == "dev-a"
        assert theirs.device_id == "dev-b"

    def test_a_submission_is_invisible_to_another_tenant(self, api_app: Any) -> None:
        run_with_repositories(
            api_app,
            lambda r: r.insert_submission(
                a_submission(tenant_id="default", submission_id="sub-1")
            ),
        )
        assert (
            run_with_repositories(api_app, lambda r: r.get_submission("sub-1"), tenant_id=OTHER)
            is None
        )

    def test_dedup_does_not_answer_from_another_tenant(self, api_app: Any) -> None:
        """A global dedup window is a side channel: it reports whether some
        other organisation has already seen a URL."""
        run_with_repositories(
            api_app,
            lambda r: r.insert_submission(
                a_submission(tenant_id="default", submission_id="sub-1")
            ),
        )
        candidate = run_with_repositories(
            api_app,
            lambda r: r.find_dedup_candidate("a" * 64, not_before=NOW - dt.timedelta(hours=1)),
            tenant_id=OTHER,
        )
        assert candidate is None

    def test_an_idempotency_key_is_scoped_to_its_tenant(self, api_app: Any) -> None:
        from ilip.intake.submissions import IdempotencyRecord

        record = IdempotencyRecord(
            tenant_id="default",
            subject_id="alice",
            key="shared-key-0001",
            request_sha256="f" * 64,
            submission_id="sub-1",
            created_at=NOW,
            expires_at=NOW + dt.timedelta(days=1),
        )
        run_with_repositories(api_app, lambda r: r.insert_idempotency_record(record))
        assert (
            run_with_repositories(
                api_app,
                lambda r: r.get_idempotency_record("alice", "shared-key-0001"),
                tenant_id=OTHER,
            )
            is None
        )

    def test_the_audit_log_is_partitioned(self, api_app: Any) -> None:
        for tenant in ("default", OTHER):
            run_with_repositories(
                api_app,
                lambda r: r.append_audit(
                    principal=None,
                    action=AuditAction.auth_failed,
                    target_type="t",
                    target_id="i",
                    trace_id="trace",
                    at=NOW,
                ),
                tenant_id=tenant,
            )

        mine = run_with_repositories(api_app, lambda r: r.audit_events())
        theirs = run_with_repositories(api_app, lambda r: r.audit_events(), tenant_id=OTHER)
        assert len(mine) == len(theirs) == 1
        assert mine[0].tenant_id == "default"
        assert theirs[0].tenant_id == OTHER

    def test_a_token_is_not_revocable_from_another_tenant(self, api_app: Any) -> None:
        """Revocation is a write. A tenant filter that covered reads and not
        writes would let one organisation disable another's integration."""
        seed_machine_token(api_app, scopes=frozenset({Permission.submission_create}))
        tokens = run_with_repositories(api_app, lambda r: r.list_tokens())
        token_id = tokens[0].token_id

        revoked = run_with_repositories(
            api_app, lambda r: r.revoke_token(token_id, at=NOW), tenant_id=OTHER
        )
        assert revoked is False
        assert run_with_repositories(api_app, lambda r: r.list_tokens())[0].revoked_at is None

    def test_a_session_is_not_revocable_from_another_tenant(self, api_app: Any) -> None:
        seed_user_session(api_app, role=Role.user, subject_id="alice")
        count = run_with_repositories(
            api_app,
            lambda r: r.revoke_sessions_for_subject("alice", at=NOW),
            tenant_id=OTHER,
        )
        assert count == 0


class TestTheTenantComesFromTheCredential:
    """Exactly two queries run before a tenant is known, and they are named."""

    def test_the_pre_tenant_lookups_are_module_level_functions(self) -> None:
        """Not methods. A method on the tenant-bound class that ignored the
        tenant would look exactly like the ones that do not."""
        assert inspect.isfunction(find_token_by_key_id)
        assert inspect.isfunction(find_session_by_hash)
        assert not hasattr(Repositories, "find_token_by_key_id")
        assert not hasattr(Repositories, "find_session_by_hash")

    def test_a_token_lookup_returns_the_tenant_it_found(self, api_app: Any) -> None:
        import asyncio

        from ilip.identity.tokens import parse_token

        plaintext = seed_machine_token(
            api_app, scopes=frozenset({Permission.submission_create}), tenant_id=OTHER
        )
        key_id = parse_token(plaintext).key_id

        async def _lookup() -> Any:
            async with api_app.state.engine.begin() as conn:
                return await find_token_by_key_id(conn, key_id)

        found = asyncio.run(_lookup())
        assert found is not None
        assert found.tenant_id == OTHER

    def test_a_session_lookup_returns_the_tenant_it_found(self, api_app: Any) -> None:
        import asyncio

        session_id = seed_user_session(api_app, role=Role.user, tenant_id=OTHER)

        async def _lookup() -> Any:
            async with api_app.state.engine.begin() as conn:
                return await find_session_by_hash(conn, hash_session_id(session_id))

        found = asyncio.run(_lookup())
        assert found is not None
        assert found.tenant_id == OTHER


class TestEveryTenantScopedTableIsReachableOnlyThroughTheLayer:
    def test_the_repository_is_constructed_with_a_tenant(self) -> None:
        """Not passed one per query. A parameter is something a caller can pass
        the wrong value for, and "pass the tenant you were given" is the
        instruction that gets followed correctly nineteen times."""
        signature = inspect.signature(Repositories.__init__)
        assert "tenant_id" in signature.parameters
        assert signature.parameters["tenant_id"].kind is inspect.Parameter.KEYWORD_ONLY

    def test_no_query_method_takes_a_tenant_argument(self) -> None:
        for name, method in inspect.getmembers(Repositories, inspect.isfunction):
            if name.startswith("_"):
                continue
            parameters = set(inspect.signature(method).parameters)
            assert "tenant_id" not in parameters, (
                f"Repositories.{name} takes a tenant_id — the filter must be "
                "structural, not a parameter each caller supplies"
            )


class TestTheChainSurvivesStorage:
    """SR-AUD-01/02 through a real round trip, not a list in memory."""

    def test_a_stored_chain_verifies(self, api_app: Any) -> None:
        principal = Principal(
            subject_id="alice", kind=PrincipalKind.human_oidc, role=Role.admin
        )
        for index in range(10):
            run_with_repositories(
                api_app,
                lambda r, i=index: r.append_audit(
                    principal=principal,
                    action=AuditAction.allowlist_changed,
                    target_type="allowlist",
                    target_id=f"value-{i}",
                    trace_id=f"trace-{i}",
                    at=NOW + dt.timedelta(seconds=i),
                    metadata={"index": str(i)},
                ),
            )

        stored = run_with_repositories(api_app, lambda r: r.audit_events())
        assert len(stored) == 10
        verify_chain(stored)

    def test_the_head_matches_the_last_entry(self, api_app: Any) -> None:
        for index in range(3):
            run_with_repositories(
                api_app,
                lambda r, i=index: r.append_audit(
                    principal=None,
                    action=AuditAction.auth_failed,
                    target_type="t",
                    target_id=str(i),
                    trace_id="trace",
                    at=NOW + dt.timedelta(seconds=i),
                ),
            )
        stored = run_with_repositories(api_app, lambda r: r.audit_events())
        head = run_with_repositories(api_app, lambda r: r.audit_head())
        assert head == stored[-1].entry_hash

    def test_metadata_survives_the_round_trip(self, api_app: Any) -> None:
        """The metadata is hashed. A dict that came back differently — reordered
        keys, an int where a string went in — would break verification, which is
        exactly how a JSON column silently corrupts a chain."""
        run_with_repositories(
            api_app,
            lambda r: r.append_audit(
                principal=None,
                action=AuditAction.submission_created,
                target_type="submission",
                target_id="sub-1",
                trace_id="trace",
                at=NOW,
                metadata={"z": "last", "a": "first", "url_sha256": "0" * 64},
            ),
        )
        stored = run_with_repositories(api_app, lambda r: r.audit_events())
        assert stored[0].metadata == {"z": "last", "a": "first", "url_sha256": "0" * 64}
        verify_chain(stored)

    def test_verification_reads_from_sequence_zero(self, api_app: Any) -> None:
        """`audit_events` is unlimited by default on purpose: a verification run
        over the tail alone reports a break at index 0 on an intact log."""
        for index in range(5):
            run_with_repositories(
                api_app,
                lambda r, i=index: r.append_audit(
                    principal=None,
                    action=AuditAction.auth_failed,
                    target_type="t",
                    target_id=str(i),
                    trace_id="trace",
                    at=NOW + dt.timedelta(seconds=i),
                ),
            )
        assert run_with_repositories(api_app, lambda r: r.audit_events())[0].seq == 0


class TestSingleUseIsEnforcedByThePredicate:
    def test_an_enrollment_credential_cannot_be_spent_twice(self, api_app: Any) -> None:
        """Two enrollments racing on one credential both pass a prior check.
        Only one can win an UPDATE whose WHERE clause names the state it
        expects."""
        from tests.conftest import seed_enrollment_credential

        seed_enrollment_credential(api_app, credential_id="cred-race")
        first = run_with_repositories(
            api_app, lambda r: r.consume_enrollment_credential("cred-race", at=NOW)
        )
        second = run_with_repositories(
            api_app, lambda r: r.consume_enrollment_credential("cred-race", at=NOW)
        )
        assert first is True
        assert second is False

    def test_a_closed_device_session_is_never_reopened_or_rewritten(self, api_app: Any) -> None:
        from tests.conftest import seed_device_session

        seed_device(api_app, device_id="dev-1")
        session = seed_device_session(
            api_app, device_id="dev-1", identity_id="alice", logon_session_id="logon-1"
        )
        run_with_repositories(
            api_app, lambda r: r.close_device_session(session.session_id, at=NOW)
        )
        run_with_repositories(
            api_app,
            lambda r: r.close_device_session(session.session_id, at=NOW + dt.timedelta(days=1)),
        )

        stored = run_with_repositories(api_app, lambda r: r.device_sessions_for("dev-1"))
        assert stored[0].ended_at == NOW
