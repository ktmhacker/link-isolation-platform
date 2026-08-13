"""Event attribution and SIEM normalisation — SR-ATTR-01, SR-ATTR-04.

SR-ATTR-01 is a construction-time property: an event that cannot name its actor
must not exist. SR-ATTR-04 is a mapping property: the same facts must be present
in both shapes, because a SIEM correlating host-based threats and one correlating
user-based threats are reading different documents about the same event.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.audit.events import (
    ECS_VERSION,
    OCSF_VERSION,
    EventEnvelope,
    EventOutcome,
    ThreatIndicator,
    to_ecs,
    to_ocsf,
)

pytestmark = pytest.mark.security

NOW = dt.datetime(2026, 8, 13, 12, 0, tzinfo=dt.UTC)


def envelope(**overrides: object) -> EventEnvelope:
    base: dict[str, object] = {
        "trace_id": "trace-1",
        "device_id": "dev-1",
        "user_id": "user-1",
        "logon_session_id": "logon-1",
        "event_time": NOW,
        "action": "submission.created",
        "outcome": EventOutcome.success,
        "hostname": "LAPTOP-01",
        "user_name": "alice@example.com",
        "url": "https://evil.example.com/a/b?c=d",
    }
    base.update(overrides)
    return EventEnvelope(**base)  # type: ignore[arg-type]


class TestEveryEventIsAttributable:
    """SR-ATTR-01: trace, device, user, logon session, server timestamp."""

    @pytest.mark.parametrize(
        "missing", ["trace_id", "device_id", "user_id", "logon_session_id"]
    )
    def test_an_event_missing_an_attribution_field_cannot_be_built(self, missing: str) -> None:
        """Refused at construction, not dropped at emit time. An unattributable
        event that reaches the SIEM is noise nobody can action."""
        with pytest.raises(ValueError, match="SR-ATTR-01"):
            envelope(**{missing: ""})

    def test_the_server_timestamp_is_required_and_aware(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            envelope(event_time=dt.datetime(2026, 8, 13, 12, 0))

    def test_all_four_fields_reach_both_shapes(self) -> None:
        event = envelope()
        ecs, ocsf = to_ecs(event), to_ocsf(event)

        assert ecs["host"]["id"] == "dev-1"
        assert ecs["user"]["id"] == "user-1"
        assert ecs["ilip"]["logon_session_id"] == "logon-1"
        assert ecs["trace_id"] == "trace-1"

        assert ocsf["device"]["uid"] == "dev-1"
        assert ocsf["actor"]["user"]["uid"] == "user-1"
        assert ocsf["actor"]["session"]["uid"] == "logon-1"
        assert ocsf["metadata"]["correlation_uid"] == "trace-1"


class TestTheClientClockIsAClaim:
    """The endpoint's clock is set by whoever controls the endpoint."""

    def test_the_server_time_is_the_event_time(self) -> None:
        claimed = NOW - dt.timedelta(hours=6)
        event = envelope(claimed_at=claimed)
        assert to_ecs(event)["@timestamp"] == "2026-08-13T12:00:00Z"
        assert to_ocsf(event)["time"] == int(NOW.timestamp() * 1000)

    def test_the_claim_is_retained_separately(self) -> None:
        claimed = NOW - dt.timedelta(hours=6)
        event = envelope(claimed_at=claimed)
        assert to_ecs(event)["ilip"]["claimed_at"] == "2026-08-13T06:00:00Z"
        assert to_ocsf(event)["unmapped"]["claimed_at"] == "2026-08-13T06:00:00Z"

    def test_skew_is_surfaced_rather_than_discarded(self) -> None:
        """A large skew is either a broken clock or an endpoint choosing when
        its actions appear to have happened. Both are worth seeing."""
        event = envelope(claimed_at=NOW - dt.timedelta(hours=6))
        assert event.clock_skew == dt.timedelta(hours=-6)
        assert to_ecs(event)["ilip"]["clock_skew_seconds"] == -21600.0

    def test_no_claim_means_no_skew(self) -> None:
        assert envelope().clock_skew is None

    def test_a_naive_claim_is_refused(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            envelope(claimed_at=dt.datetime(2026, 8, 13, 6, 0))


class TestEcsShape:
    """SR-ATTR-04, the mapped field set."""

    def test_declares_its_ecs_version(self) -> None:
        assert to_ecs(envelope())["ecs"]["version"] == ECS_VERSION

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            (("host", "id"), "dev-1"),
            (("host", "name"), "LAPTOP-01"),
            (("user", "id"), "user-1"),
            (("user", "name"), "alice@example.com"),
            (("event", "action"), "submission.created"),
            (("event", "outcome"), "success"),
            (("url", "full"), "https://evil.example.com/a/b?c=d"),
            (("url", "domain"), "evil.example.com"),
        ],
    )
    def test_the_minimum_mapped_fields_are_present(
        self, path: tuple[str, ...], expected: str
    ) -> None:
        doc = to_ecs(envelope())
        for key in path[:-1]:
            doc = doc[key]
        assert doc[path[-1]] == expected

    def test_related_entities_support_the_pivot(self) -> None:
        """`related.*` is what makes 'every event touching this host' one query
        rather than a union across every field a host id might land in."""
        doc = to_ecs(envelope())
        assert "dev-1" in doc["related"]["hosts"]
        assert "LAPTOP-01" in doc["related"]["hosts"]
        assert "user-1" in doc["related"]["user"]
        assert "alice@example.com" in doc["related"]["user"]

    def test_threat_indicators_are_mapped(self) -> None:
        event = envelope(
            indicators=(
                ThreatIndicator(type="url", value="https://evil.example.com", confidence=80),
            )
        )
        indicator = to_ecs(event)["threat"]["indicator"][0]
        assert indicator["type"] == "url"
        assert indicator["confidence"] == 80

    def test_absent_optional_fields_are_omitted_not_nulled(self) -> None:
        doc = to_ecs(envelope(url=None, hostname=None, user_name=None))
        assert "url" not in doc
        assert "name" not in doc["host"]
        assert "name" not in doc["user"]


class TestOcsfShape:
    def test_declares_its_ocsf_version(self) -> None:
        assert to_ocsf(envelope())["metadata"]["version"] == OCSF_VERSION

    def test_time_is_epoch_milliseconds(self) -> None:
        assert to_ocsf(envelope())["time"] == int(NOW.timestamp() * 1000)
        # Milliseconds, not seconds: a 1000x-off timestamp lands events in 1970
        # or the far future, and both silently break SIEM correlation windows.
        assert to_ocsf(envelope())["time"] > 1_000_000_000_000

    @pytest.mark.parametrize(
        ("outcome", "status_id"),
        [(EventOutcome.unknown, 0), (EventOutcome.success, 1), (EventOutcome.failure, 2)],
    )
    def test_status_id_is_mapped_explicitly(
        self, outcome: EventOutcome, status_id: int
    ) -> None:
        """Mapped by name, not by enum ordinal — reordering `EventOutcome` must
        not silently relabel every historical event."""
        assert to_ocsf(envelope(outcome=outcome))["status_id"] == status_id

    def test_url_is_mapped(self) -> None:
        doc = to_ocsf(envelope())
        assert doc["url"]["url_string"] == "https://evil.example.com/a/b?c=d"
        assert doc["url"]["hostname"] == "evil.example.com"

    def test_indicators_become_observables(self) -> None:
        event = envelope(indicators=(ThreatIndicator(type="url", value="https://e.example"),))
        assert to_ocsf(event)["observables"][0]["value"] == "https://e.example"


class TestTheTwoShapesAgree:
    """The property that makes independent correlation trustworthy."""

    @pytest.mark.parametrize(
        "outcome", [EventOutcome.success, EventOutcome.failure, EventOutcome.unknown]
    )
    def test_the_same_facts_appear_in_both(self, outcome: EventOutcome) -> None:
        event = envelope(outcome=outcome)
        ecs, ocsf = to_ecs(event), to_ocsf(event)

        assert ecs["host"]["id"] == ocsf["device"]["uid"]
        assert ecs["host"]["name"] == ocsf["device"]["hostname"]
        assert ecs["user"]["id"] == ocsf["actor"]["user"]["uid"]
        assert ecs["user"]["name"] == ocsf["actor"]["user"]["name"]
        assert ecs["event"]["action"] == ocsf["activity_name"]
        assert ecs["event"]["outcome"] == ocsf["status"]
        assert ecs["url"]["full"] == ocsf["url"]["url_string"]
        assert ecs["url"]["domain"] == ocsf["url"]["hostname"]
        assert ecs["trace_id"] == ocsf["unmapped"]["trace_id"]

    def test_both_are_derived_from_the_envelope_not_from_each_other(self) -> None:
        """A field only one emitter knows about must not vanish from the other.

        Deriving OCSF from the ECS document would make it a lossy view of a
        lossy view; this asserts each emitter reads the envelope directly.
        """
        event = envelope(extra={"isolation_class": "strict"})
        assert to_ecs(event)["ilip"]["isolation_class"] == "strict"
        assert to_ocsf(event)["unmapped"]["isolation_class"] == "strict"

    def test_a_url_without_a_host_does_not_invent_a_domain(self) -> None:
        event = envelope(url="not-a-url")
        assert "domain" not in to_ecs(event)["url"]
        assert "hostname" not in to_ocsf(event)["url"]
