"""The device-usage timeline — SR-ATTR-03.

The verification method the spec names is *timeline query tests across
reassignment*, so that is what most of this file is: a device that passes through
three users, queried afterwards about each of them.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.identity.device_sessions import (
    DeviceSession,
    LogonType,
    TimelineError,
    close_device_session,
    devices_used_by,
    open_device_session,
    session_at,
    sessions_for_device,
    users_on_device,
)

pytestmark = pytest.mark.security

DAY = dt.datetime(2026, 8, 13, tzinfo=dt.UTC)
DEVICE = "dev-1"


def at(hour: int, minute: int = 0) -> dt.datetime:
    return DAY + dt.timedelta(hours=hour, minutes=minute)


def shift(identity: str, start: int, end: int | None, device: str = DEVICE) -> DeviceSession:
    session = open_device_session(
        device_id=device,
        identity_id=identity,
        logon_session_id=f"logon-{identity}-{start}",
        logon_type=LogonType.interactive,
        now=at(start),
    )
    if end is not None:
        session = close_device_session(session, now=at(end))
    return session


#: A shared kiosk over one day: three users, back to back, then reassigned.
SHIFTS = [
    shift("alice", 6, 14),
    shift("bob", 14, 22),
    shift("carol", 22, None),  # still logged on
]


class TestOpeningAndClosing:
    def test_a_new_session_is_open(self) -> None:
        assert shift("alice", 9, None).is_open

    def test_closing_sets_the_end(self) -> None:
        assert shift("alice", 9, 17).ended_at == at(17)

    def test_closing_twice_keeps_the_first_end(self) -> None:
        once = shift("alice", 9, 17)
        twice = close_device_session(once, now=at(20))
        assert twice.ended_at == at(17)

    def test_a_session_cannot_end_before_it_starts(self) -> None:
        """A negative-length interval is a clock problem upstream, and writing it
        into the evidence would make the timeline lie rather than fail."""
        with pytest.raises(TimelineError):
            close_device_session(shift("alice", 9, None), now=at(8))

    def test_naive_timestamps_are_refused(self) -> None:
        with pytest.raises(TimelineError):
            open_device_session(
                device_id=DEVICE,
                identity_id="alice",
                logon_session_id="logon-1",
                logon_type=LogonType.interactive,
                now=dt.datetime(2026, 8, 13, 9, 0),
            )

    @pytest.mark.parametrize(
        ("device", "identity", "logon"),
        [("", "alice", "l"), (DEVICE, "", "l"), (DEVICE, "alice", "")],
    )
    def test_an_unattributable_session_is_refused(
        self, device: str, identity: str, logon: str
    ) -> None:
        with pytest.raises(TimelineError):
            open_device_session(
                device_id=device,
                identity_id=identity,
                logon_session_id=logon,
                logon_type=LogonType.interactive,
                now=at(9),
            )


class TestHistoricalQueriesAcrossReassignment:
    """SR-ATTR-03: the timeline stays answerable after the device changes hands."""

    @pytest.mark.parametrize(
        ("hour", "expected"),
        [(7, "alice"), (13, "alice"), (15, "bob"), (21, "bob"), (23, "carol")],
    )
    def test_who_was_on_the_device_at_a_given_time(self, hour: int, expected: str) -> None:
        found = session_at(DEVICE, at(hour), SHIFTS)
        assert found is not None
        assert found.identity_id == expected

    def test_before_the_first_session_nobody_was_on_it(self) -> None:
        assert session_at(DEVICE, at(3), SHIFTS) is None

    def test_an_open_session_covers_everything_after_it(self) -> None:
        """Carol never logged off; the query must still answer for next week."""
        found = session_at(DEVICE, at(24 * 7), SHIFTS)
        assert found is not None
        assert found.identity_id == "carol"

    def test_the_handover_instant_belongs_to_the_starting_session(self) -> None:
        """Half-open intervals: an event at exactly 14:00 is bob's, not alice's.

        Without a stated convention a boundary event is attributed to both users
        or to neither, and in an investigation both answers are wrong.
        """
        found = session_at(DEVICE, at(14), SHIFTS)
        assert found is not None
        assert found.identity_id == "bob"

    def test_every_user_of_the_device_is_listed(self) -> None:
        assert users_on_device(DEVICE, SHIFTS) == ["alice", "bob", "carol"]

    def test_users_can_be_scoped_to_a_window(self) -> None:
        assert users_on_device(DEVICE, SHIFTS, start=at(15), end=at(16)) == ["bob"]

    def test_a_window_spanning_a_handover_returns_both(self) -> None:
        assert users_on_device(DEVICE, SHIFTS, start=at(13), end=at(15)) == ["alice", "bob"]

    def test_reassignment_does_not_rewrite_the_past(self) -> None:
        """The property the whole model exists for.

        After the device is handed to a fourth user, the answer to "who was on
        it at 07:00" is still alice. A `current_user` column would have lost it.
        """
        later = [*SHIFTS, shift("dave", 30, None)]
        found = session_at(DEVICE, at(7), later)
        assert found is not None
        assert found.identity_id == "alice"
        assert users_on_device(DEVICE, later) == ["alice", "bob", "carol", "dave"]

    def test_sessions_are_returned_oldest_first(self) -> None:
        ordered = sessions_for_device(DEVICE, list(reversed(SHIFTS)))
        assert [s.identity_id for s in ordered] == ["alice", "bob", "carol"]


class TestTheQueryFromTheUserSide:
    """The same intervals, asked about a person rather than a machine."""

    def test_devices_used_by_a_person(self) -> None:
        sessions = [
            shift("alice", 6, 10, device="dev-1"),
            shift("alice", 11, 15, device="dev-2"),
            shift("bob", 16, 20, device="dev-3"),
        ]
        assert devices_used_by("alice", sessions) == ["dev-1", "dev-2"]

    def test_a_person_on_an_unusual_device_is_visible(self) -> None:
        """§8.3 names this as an anomaly signal; the query has to support it."""
        sessions = [shift("alice", 6, 10, device=f"dev-{i}") for i in range(3)]
        assert len(devices_used_by("alice", sessions)) == 3

    def test_windowing_applies_from_this_side_too(self) -> None:
        sessions = [
            shift("alice", 6, 10, device="dev-1"),
            shift("alice", 20, 22, device="dev-2"),
        ]
        assert devices_used_by("alice", sessions, start=at(19), end=at(23)) == ["dev-2"]

    def test_an_inverted_window_is_refused(self) -> None:
        with pytest.raises(TimelineError):
            users_on_device(DEVICE, SHIFTS, start=at(15), end=at(14))


class TestOverlappingSessions:
    def test_the_most_recently_started_covering_session_wins(self) -> None:
        """A service logon running underneath an interactive one is normal; the
        interactive one is the answer to 'who was using this machine'."""
        service = shift("svc-backup", 0, None)
        interactive = shift("alice", 9, 17)
        found = session_at(DEVICE, at(10), [service, interactive])
        assert found is not None
        assert found.identity_id == "alice"

    def test_logon_type_distinguishes_people_from_services(self) -> None:
        assert LogonType.interactive.is_human is True
        assert LogonType.remote_interactive.is_human is True
        assert LogonType.service.is_human is False
        assert LogonType.network.is_human is False
