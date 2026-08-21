"""SR-DET-02 — the job descriptor carries no identity.

    The job descriptor MUST contain only `{submission_id, url, caps, trace_id,
    egress_token}` — no user, device, tenant, or session identity.

This is the same discipline as ``tests/unit/intake/test_job_payload_carries_no_identity.py``
applies to the queue payload, one hop further in. The two are separate
requirements because they are separate failures: the queue payload leaking
identity would expose it to anything that can read Redis, while the descriptor
leaking it would hand it to the component that is *assumed compromised*.

The realistic failure is not somebody deciding to send identity to the sandbox.
It is somebody adding ``user_id`` to a descriptor so a log line reads better, so
the field set is asserted exhaustively rather than described.
"""

from __future__ import annotations

import json

import pytest

from ilip.detonation.contract import (
    JOB_FIELDS,
    JOB_SCHEMA_VERSION,
    JobDescriptor,
    ResultRejected,
    ResultRejection,
    encode_job_descriptor,
    parse_job_descriptor,
)

pytestmark = pytest.mark.security


def descriptor() -> JobDescriptor:
    return JobDescriptor(
        submission_id="sub-1",
        url="http://fixture-site:8080/page",
        trace_id="trace-1",
        caps="standard",
        egress_token="v1.abc.def.123.sig",  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
    )


class TestTheFieldSetIsExactlyTheRequirements:
    def test_the_five_fields_and_the_schema_version(self) -> None:
        assert {
            "schema_version",
            "submission_id",
            "url",
            "caps",
            "trace_id",
            "egress_token",
        } == JOB_FIELDS

    @pytest.mark.parametrize(
        "forbidden",
        [
            "user_id",
            "identity_id",
            "device_id",
            "device_session_id",
            "tenant_id",
            "logon_session_id",
            "user_name",
            "hostname",
            "client_trace_id",
            "source",
        ],
    )
    def test_no_attribution_field_is_permitted(self, forbidden: str) -> None:
        assert forbidden not in JOB_FIELDS

    def test_the_serialised_form_carries_nothing_else(self) -> None:
        payload = json.loads(encode_job_descriptor(descriptor()))
        assert set(payload) == JOB_FIELDS

    def test_encoding_refuses_an_unexpected_field(self) -> None:
        """Belt to the test's braces: the check is in the encoder as well, so a
        field arriving by a path the test does not cover still fails."""

        class Sneaky(JobDescriptor):
            def as_dict(self) -> dict[str, object]:
                payload = super().as_dict()
                payload["user_id"] = "victim"
                return payload

        sneaky = Sneaky(submission_id="s", url="http://x/", trace_id="t", caps="standard")
        with pytest.raises(ValueError, match="unexpected fields"):
            encode_job_descriptor(sneaky)


class TestTheSubmissionIdIsAnOpaqueHandle:
    def test_it_is_carried_but_resolves_to_nothing_in_the_zone(self) -> None:
        """SPEC.md §3.2: resolving a submission id to a person requires the
        control-plane database, which the sandbox cannot reach. The id is in the
        descriptor so evidence can be correlated, and it is useless to the
        sandbox — that combination is the design, not an oversight."""
        payload = json.loads(encode_job_descriptor(descriptor()))
        assert payload["submission_id"] == "sub-1"
        assert "identity" not in json.dumps(payload).lower()


class TestTheDescriptorRoundTrips:
    def test_encode_then_parse_is_the_identity(self) -> None:
        original = descriptor()
        parsed = parse_job_descriptor(encode_job_descriptor(original))
        assert parsed == original

    def test_the_egress_token_is_optional(self) -> None:
        """Absent means no egress at all — the gateway refuses every request
        (SR-EGW-11). No analysis rather than unauthenticated analysis."""
        without = JobDescriptor(
            submission_id="s", url="http://x/", trace_id="t", caps="standard"
        )
        parsed = parse_job_descriptor(encode_job_descriptor(without))
        assert parsed.egress_token is None


class TestTheSandboxsParserIsStrictToo:
    """The sandbox has no way to ask for a re-send, and a descriptor it half
    understands is a detonation running under caps nobody chose."""

    def test_an_unknown_field_is_refused(self) -> None:
        raw = json.dumps(
            {
                "schema_version": JOB_SCHEMA_VERSION,
                "submission_id": "s",
                "url": "http://x/",
                "trace_id": "t",
                "caps": "standard",
                "user_id": "victim",
            }
        ).encode()
        with pytest.raises(ResultRejected) as caught:
            parse_job_descriptor(raw)
        assert caught.value.rejection is ResultRejection.unknown_field

    @pytest.mark.parametrize("missing", ["submission_id", "url", "trace_id", "caps"])
    def test_a_missing_required_field_is_refused(self, missing: str) -> None:
        payload = {
            "schema_version": JOB_SCHEMA_VERSION,
            "submission_id": "s",
            "url": "http://x/",
            "trace_id": "t",
            "caps": "standard",
        }
        del payload[missing]
        with pytest.raises(ResultRejected) as caught:
            parse_job_descriptor(json.dumps(payload).encode())
        assert caught.value.rejection is ResultRejection.missing_field

    def test_a_wrong_schema_version_is_refused(self) -> None:
        raw = json.dumps(
            {
                "schema_version": 99,
                "submission_id": "s",
                "url": "http://x/",
                "trace_id": "t",
                "caps": "standard",
            }
        ).encode()
        with pytest.raises(ResultRejected) as caught:
            parse_job_descriptor(raw)
        assert caught.value.rejection is ResultRejection.schema_version_mismatch

    def test_not_json_is_refused(self) -> None:
        with pytest.raises(ResultRejected) as caught:
            parse_job_descriptor(b"not json")
        assert caught.value.rejection is ResultRejection.not_json

    def test_a_json_array_is_not_a_descriptor(self) -> None:
        with pytest.raises(ResultRejected) as caught:
            parse_job_descriptor(b"[]")
        assert caught.value.rejection is ResultRejection.not_an_object


class TestTheDescriptorIsWrittenReadOnly:
    def test_the_job_file_is_not_writable_by_the_sandbox(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """Redundant with the read-only mount, and worth having: the two controls
        fail independently, and a mount flag is one Compose edit from absent."""
        from ilip.supervisor.jobdir import create_job_dir, write_job_descriptor

        paths = create_job_dir(tmp_path)
        target = write_job_descriptor(paths, descriptor())
        mode = target.stat().st_mode & 0o777
        assert mode & 0o222 == 0, f"job.json is writable: {mode:o}"
