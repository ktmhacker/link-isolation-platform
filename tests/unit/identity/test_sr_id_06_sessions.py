"""Sessions: idle timeout, absolute timeout, server-side logout — SR-ID-06.

The absolute timeout gets the most attention here because it is the one that is
usually missing. An idle timeout alone is defeated by any attacker who holds a
stolen session identifier and touches it periodically; the session then lives
forever, and the timeout is decoration.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.identity.rbac import Permission, PrincipalKind, Role, principal_allows
from ilip.identity.sessions import (
    ABSOLUTE_TIMEOUT,
    IDLE_TIMEOUT,
    Session,
    SessionExpired,
    SessionState,
    hash_session_id,
    issue_session,
    resolve_session,
    revoke_session,
    touch_session,
)

pytestmark = pytest.mark.security

NOW = dt.datetime(2026, 8, 12, 9, 0, tzinfo=dt.UTC)


def start(**overrides: object) -> tuple[str, Session]:
    kwargs: dict[str, object] = {
        "subject_id": "user-42",
        "role": Role.analyst,
        "kind": PrincipalKind.human_oidc,
        "now": NOW,
    }
    kwargs.update(overrides)
    return issue_session(**kwargs)  # type: ignore[arg-type]


class TestIssuance:
    def test_identifier_is_not_recoverable_from_the_record(self) -> None:
        session_id, record = start()
        assert session_id not in repr(record)
        assert record.session_id_hash == hash_session_id(session_id)
        assert record.session_id_hash != session_id

    def test_identifiers_are_unique_and_long(self) -> None:
        ids = {start()[0] for _ in range(50)}
        assert len(ids) == 50
        assert all(len(i) >= 32 for i in ids)

    def test_a_fresh_session_is_active(self) -> None:
        _, record = start()
        assert record.state_at(NOW) is SessionState.active

    def test_naive_timestamps_are_refused(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            start(now=dt.datetime(2026, 8, 12, 9, 0))

    def test_machine_identities_do_not_get_sessions(self) -> None:
        """A token is already revocable and expiring; a session would be a
        second, longer-lived credential that revoking the token would not kill."""
        with pytest.raises(ValueError, match="do not get sessions"):
            start(kind=PrincipalKind.machine_token, role=Role.integration)


class TestIdleTimeout:
    def test_a_session_used_within_the_window_stays_active(self) -> None:
        session_id, record = start()
        later = NOW + IDLE_TIMEOUT - dt.timedelta(minutes=1)
        principal, touched = resolve_session(session_id, record, now=later)
        assert principal.subject_id == "user-42"
        assert touched.last_seen_at == later

    def test_a_session_idle_past_the_window_is_dead(self) -> None:
        session_id, record = start()
        later = NOW + IDLE_TIMEOUT + dt.timedelta(seconds=1)
        with pytest.raises(SessionExpired) as caught:
            resolve_session(session_id, record, now=later)
        assert caught.value.state is SessionState.idle_expired

    def test_the_boundary_is_closed(self) -> None:
        """Exactly at the timeout is expired, not active."""
        session_id, record = start()
        with pytest.raises(SessionExpired):
            resolve_session(session_id, record, now=NOW + IDLE_TIMEOUT)

    def test_activity_slides_the_idle_window(self) -> None:
        session_id, record = start()
        for step in range(1, 5):
            when = NOW + dt.timedelta(minutes=20 * step)
            _, record = resolve_session(session_id, record, now=when)
        assert record.state_at(NOW + dt.timedelta(minutes=85)) is SessionState.active


class TestAbsoluteTimeout:
    """The timeout an attacker cannot defeat by staying active."""

    def test_a_continuously_used_session_still_dies(self) -> None:
        session_id, record = start()
        when = NOW
        # Touch it every ten minutes, well inside the idle window, for longer
        # than the absolute window.
        while when < NOW + ABSOLUTE_TIMEOUT - dt.timedelta(minutes=10):
            when += dt.timedelta(minutes=10)
            _, record = resolve_session(session_id, record, now=when)

        past_absolute = NOW + ABSOLUTE_TIMEOUT + dt.timedelta(seconds=1)
        with pytest.raises(SessionExpired) as caught:
            resolve_session(session_id, record, now=past_absolute)
        assert caught.value.state is SessionState.absolute_expired

    def test_touching_does_not_move_created_at(self) -> None:
        _, record = start()
        touched = touch_session(record, now=NOW + dt.timedelta(hours=4))
        assert touched.created_at == NOW

    def test_the_absolute_boundary_is_closed(self) -> None:
        session_id, record = start()
        record = touch_session(record, now=NOW + ABSOLUTE_TIMEOUT)
        with pytest.raises(SessionExpired) as caught:
            resolve_session(session_id, record, now=NOW + ABSOLUTE_TIMEOUT)
        assert caught.value.state is SessionState.absolute_expired

    def test_absolute_expiry_outranks_idle_expiry(self) -> None:
        """Both expired at once must report the absolute cause.

        The two mean different things to whoever reads the audit log later.
        """
        _, record = start()
        very_late = NOW + ABSOLUTE_TIMEOUT + dt.timedelta(hours=1)
        assert record.state_at(very_late) is SessionState.absolute_expired


class TestLogoutIsServerSide:
    def test_a_revoked_session_is_refused(self) -> None:
        session_id, record = start()
        record = revoke_session(record, now=NOW + dt.timedelta(minutes=5))
        with pytest.raises(SessionExpired) as caught:
            resolve_session(session_id, record, now=NOW + dt.timedelta(minutes=6))
        assert caught.value.state is SessionState.revoked

    def test_revocation_beats_an_otherwise_valid_session(self) -> None:
        """Logout must not depend on the client discarding its cookie — an
        attacker who copied it never agreed to that."""
        session_id, record = start()
        revoked = revoke_session(record, now=NOW)
        with pytest.raises(SessionExpired):
            resolve_session(session_id, revoked, now=NOW + dt.timedelta(minutes=1))

    def test_revocation_does_not_mutate_the_original(self) -> None:
        _, record = start()
        revoked = revoke_session(record, now=NOW)
        assert record.revoked_at is None
        assert revoked.revoked_at == NOW

    def test_revoking_twice_keeps_the_first_timestamp(self) -> None:
        _, record = start()
        once = revoke_session(record, now=NOW)
        twice = revoke_session(once, now=NOW + dt.timedelta(hours=1))
        assert twice.revoked_at == NOW


class TestIdentifierBinding:
    def test_a_wrong_identifier_is_refused(self) -> None:
        _, record = start()
        other_id, _ = start()
        with pytest.raises(SessionExpired):
            resolve_session(other_id, record, now=NOW)

    def test_the_stored_hash_is_not_accepted_as_the_identifier(self) -> None:
        """Someone with read access to the sessions table must not be able to
        replay what they read."""
        _, record = start()
        with pytest.raises(SessionExpired):
            resolve_session(record.session_id_hash, record, now=NOW)


class TestResolvedPrincipal:
    def test_role_comes_from_the_record_not_the_request(self) -> None:
        session_id, record = start(role=Role.user)
        principal, _ = resolve_session(session_id, record, now=NOW)
        assert principal.role is Role.user
        assert principal_allows(principal, Permission.ioc_approve) is False

    def test_attribution_fields_are_carried(self) -> None:
        session_id, record = start(device_id="dev-7", logon_session_id="logon-2")
        principal, _ = resolve_session(session_id, record, now=NOW)
        assert (principal.device_id, principal.logon_session_id) == ("dev-7", "logon-2")

    def test_a_resolved_principal_is_not_a_machine(self) -> None:
        session_id, record = start()
        principal, _ = resolve_session(session_id, record, now=NOW)
        assert principal.is_machine is False


def test_timeouts_have_sane_defaults() -> None:
    """A configuration slip that made these enormous would disable the control
    silently; the suite states the intended order of magnitude."""
    assert dt.timedelta(minutes=5) <= IDLE_TIMEOUT <= dt.timedelta(hours=1)
    assert dt.timedelta(hours=1) <= ABSOLUTE_TIMEOUT <= dt.timedelta(hours=24)
    assert IDLE_TIMEOUT < ABSOLUTE_TIMEOUT
