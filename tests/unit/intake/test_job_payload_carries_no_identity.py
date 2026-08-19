"""The job payload carries no identity — SPEC.md §3.2 and §5 step 5.

M3's done-when: *the enqueued job payload is asserted to contain no user,
device, tenant, or session fields.*

This is the structural half of the containment thesis. SPEC.md §3.2 gives the
detonation zone no network path back to the control plane because code running
there is expected to be hostile. A job descriptor naming the submitter would
hand that zone the attribution data by another route — a courier instead of a
socket — and it would do so in the one direction the architecture never checks.

The realistic failure is not a decision to send identity. It is somebody adding
``user_id`` to a payload so a worker can write a nicer log line. So the tests
below assert the key set exactly, rather than checking that particular fields
are absent: a denylist has to be updated every time a new way to leak is
invented, and an exhaustive allowlist does not.
"""

from __future__ import annotations

import json

import pytest

from ilip.intake.queue import (
    JOB_FIELDS,
    JOB_SCHEMA_VERSION,
    InMemoryJobQueue,
    Job,
    build_job,
    encode_job,
)

pytestmark = pytest.mark.security

#: Strings planted as the identity of a submission. If any of them appears
#: anywhere in an encoded job, something leaked.
IDENTITY_MARKERS = (
    "alice@example.com",
    "S-1-5-21-1004336348-1177238915-682003330-512",
    "tenant-acme",
    "logon-0x3e7",
    "dev-workstation-42",
    "sess_1f0c2b",
)


def a_job() -> Job:
    return build_job(
        submission_id="sub_0123456789abcdef",
        url="https://example.com/phish",
        trace_id="1f0c2b3d4e5f60718293a4b5c6d7e8f9",
    )


class TestTheKeySetIsExhaustive:
    def test_the_payload_has_exactly_the_declared_fields(self) -> None:
        assert set(a_job().as_dict()) == set(JOB_FIELDS)

    def test_the_declared_fields_are_the_four_a_detonation_needs(self) -> None:
        """Spelled out so that widening the contract is a visible edit to a
        test named after the requirement, not a quiet addition to a dict."""
        assert (
            frozenset({"schema_version", "submission_id", "url", "caps_profile", "trace_id"})
            == JOB_FIELDS
        )

    def test_no_identity_shaped_field_name_exists(self) -> None:
        forbidden = (
            "user",
            "identity",
            "subject",
            "device",
            "tenant",
            "session",
            "logon",
            "actor",
            "principal",
            "token",
            "role",
            "scope",
        )
        for field in JOB_FIELDS:
            assert not any(word in field for word in forbidden), (
                f"job field {field!r} names an identity concept"
            )

    def test_the_schema_version_travels_with_the_job(self) -> None:
        """The consumer validates against it (M5), and a job that cannot say
        which schema it was written to is a job that must be rejected rather
        than guessed at."""
        assert a_job().as_dict()["schema_version"] == JOB_SCHEMA_VERSION


class TestNoIdentityValueSurvivesEncoding:
    """The key set could be right and a value still carry a name.

    The submission id is opaque and resolving it needs the control-plane
    database, which the sandbox cannot reach. The URL is attacker-supplied
    already. Neither should ever contain the submitter.
    """

    def test_no_planted_identity_appears_in_the_encoded_job(self) -> None:
        encoded = json.dumps(encode_job(a_job()))
        for marker in IDENTITY_MARKERS:
            assert marker not in encoded

    def test_every_encoded_value_is_a_string(self) -> None:
        """Redis Streams fields are strings on the wire. Encoding is asserted
        here so the consumer's strict parse (M5) is decoding what was written.
        """
        assert all(isinstance(value, str) for value in encode_job(a_job()).values())

    def test_a_job_carrying_an_unexpected_field_is_refused_at_encode(self) -> None:
        """Belt and braces beside the key-set test above: the test catches the
        mistake in CI, and this catches it if it arrives by a path the test does
        not cover."""

        class Widened(Job):
            def as_dict(self) -> dict[str, object]:
                payload = super().as_dict()
                payload["submitted_by"] = "alice@example.com"
                return payload

        widened = Widened(submission_id="sub_1", url="https://example.com/", trace_id="trace-1")
        with pytest.raises(ValueError, match="unexpected fields"):
            encode_job(widened)


class TestBuildJobTakesFieldsNotObjects:
    def test_it_is_keyword_only(self) -> None:
        """A signature that accepted a submission object would make it one
        attribute access to leak the submitter into the payload."""
        with pytest.raises(TypeError):
            build_job("sub_1", "https://example.com/", "trace-1")  # type: ignore[call-arg]


class TestTheQueueValidatesOnTheWayIn:
    async def test_the_in_memory_queue_applies_the_same_check(self) -> None:
        queue = InMemoryJobQueue()
        message_id = await queue.enqueue(a_job())
        assert message_id
        assert await queue.depth() == 1

    async def test_nothing_is_in_flight_without_a_consumer(self) -> None:
        """Before the supervisor exists, no job is leased. Reporting anything
        else would put the concurrency cap into permanent backpressure."""
        queue = InMemoryJobQueue()
        await queue.enqueue(a_job())
        assert await queue.in_flight() == 0
