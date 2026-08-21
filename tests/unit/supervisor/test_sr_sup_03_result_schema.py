"""SR-SUP-03: the strict result schema, and the corpus that tries to get past it.

    The result MUST be validated against a strict schema: unknown fields
    rejected, all strings length-capped, numeric ranges enforced. Malformed
    result corpus (fuzzed) ⇒ rejected with `invalid`, never a crash.

Two clauses, and the second is the one that decides how this file is written.
"Never a crash" is not provable by asserting that a particular input is
rejected — it is a claim about *every* input, so the corpus is built to be
hostile in kind rather than long in count: each case is a different way of being
wrong, and each asserts the specific rejection reason rather than merely that
something was raised. A test that accepts any exception would pass on a
``RecursionError`` escaping the parser, which is precisely the failure the
requirement is about.

The forged-identity cases (``submission_id`` and friends) belong to SR-SUP-08 and
live in ``test_sr_sup_07_08_binding.py``; what they assert here is only that the
schema has never heard of those fields.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from ilip.detonation.caps import STANDARD
from ilip.detonation.contract import (
    MAX_RESULT_JSON_BYTES,
    RESULT_SCHEMA_VERSION,
    ResultRejected,
    ResultRejection,
    load_result_bytes,
    validate_result,
)

pytestmark = pytest.mark.security


def valid_payload(**overrides: Any) -> dict[str, Any]:
    """The smallest result that passes, as the baseline every case mutates."""
    payload: dict[str, Any] = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "status": "complete",
        "final_url": "http://fixture-site:8080/page",
        "redirect_chain": [{"url": "http://fixture-site:8080/page", "status": 200}],
        "page_title": "a page",
        "console_lines": ["log: hello"],
        "artifacts": [],
        "error": None,
        "isolation_self_report": "Linux version 6.1.0",
    }
    payload.update(overrides)
    return payload


class TestTheBaselineIsAccepted:
    """A schema that rejects everything satisfies the letter of SR-SUP-03 and is
    useless. The negative cases below only mean something against this."""

    def test_a_well_formed_result_validates(self) -> None:
        result = validate_result(valid_payload(), caps=STANDARD)
        assert result.status == "complete"
        assert result.redirect_chain == (("http://fixture-site:8080/page", 200),)
        assert result.console_lines == ("log: hello",)

    def test_optional_collections_may_be_absent(self) -> None:
        payload = valid_payload()
        for key in ("redirect_chain", "console_lines", "artifacts"):
            del payload[key]
        result = validate_result(payload, caps=STANDARD)
        assert result.redirect_chain == ()
        assert result.console_lines == ()
        assert result.artifacts == ()


class TestUnknownFieldsAreRefused:
    """The first clause of SR-SUP-03, and the reason the vocabulary is closed."""

    @pytest.mark.parametrize(
        "field_name",
        [
            "submission_id",  # SR-SUP-08's forgery, refused at the vocabulary
            "trace_id",
            "tenant_id",
            "artifact_key",  # SR-SUP-07: a result may not choose a storage key
            "isolation_class",  # SR-DET-13: the supervisor decides this
            "__proto__",
            "",
        ],
    )
    def test_a_field_the_schema_never_heard_of(self, field_name: str) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(**{field_name: "x"}), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.unknown_field

    def test_the_rejection_names_the_field(self) -> None:
        """An alert that cannot say which field is an alert nobody can act on."""
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(submission_id="other"), caps=STANDARD)
        assert "submission_id" in caught.value.detail


class TestTypesAreNotCoerced:
    """Every one of these is a value some parser would helpfully convert."""

    @pytest.mark.parametrize(
        ("key", "value"),
        [
            ("status", 1),
            ("status", None),
            ("status", ["complete"]),
            ("final_url", 42),
            ("page_title", {"a": 1}),
            ("console_lines", "not a list"),
            ("redirect_chain", {"url": "x"}),
            ("artifacts", "[]"),
            ("error", 7),
        ],
    )
    def test_wrong_type_is_refused_not_converted(self, key: str, value: Any) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(**{key: value}), caps=STANDARD)
        assert caught.value.rejection in {
            ResultRejection.wrong_type,
            ResultRejection.missing_field,
        }

    def test_a_numeric_string_status_code_is_not_an_int(self) -> None:
        """`"200"` is what a JSON encoder in another language produces, and
        accepting it would mean the evidence's types depend on the sandbox's
        serialiser."""
        payload = valid_payload(redirect_chain=[{"url": "http://x/", "status": "200"}])
        with pytest.raises(ResultRejected) as caught:
            validate_result(payload, caps=STANDARD)
        assert caught.value.rejection is ResultRejection.value_out_of_range

    def test_true_is_not_a_status_code(self) -> None:
        """`bool` is a subclass of `int`. A naive isinstance check lets `True`
        through and records HTTP status 1."""
        payload = valid_payload(redirect_chain=[{"url": "http://x/", "status": True}])
        with pytest.raises(ResultRejected) as caught:
            validate_result(payload, caps=STANDARD)
        assert caught.value.rejection is ResultRejection.value_out_of_range


class TestStringsAreLengthCapped:
    @pytest.mark.parametrize(
        ("key", "length"),
        [("final_url", 4096), ("page_title", 2048), ("error", 8192)],
    )
    def test_over_the_cap_is_refused(self, key: str, length: int) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(**{key: "a" * length}), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.string_too_long

    def test_an_oversized_console_line_is_truncated_not_fatal(self) -> None:
        """Survivable by design: a page printing a 10 MB line should cost one
        line of evidence, not the whole detonation."""
        payload = valid_payload(console_lines=["x" * 100_000])
        result = validate_result(payload, caps=STANDARD)
        assert len(result.console_lines[0]) == 2048
        assert "console_line" in result.truncations


class TestNumericRangesAreEnforced:
    @pytest.mark.parametrize("status", [99, 600, -1, 0, 10_000])
    def test_an_impossible_http_status(self, status: int) -> None:
        payload = valid_payload(redirect_chain=[{"url": "http://x/", "status": status}])
        with pytest.raises(ResultRejected) as caught:
            validate_result(payload, caps=STANDARD)
        assert caught.value.rejection is ResultRejection.value_out_of_range

    def test_a_negative_artifact_size(self) -> None:
        payload = valid_payload(
            artifacts=[{"name": "a.png", "kind": "screenshot", "sha256": "0" * 64, "bytes": -1}]
        )
        with pytest.raises(ResultRejected) as caught:
            validate_result(payload, caps=STANDARD)
        assert caught.value.rejection is ResultRejection.value_out_of_range


class TestCollectionsAreBoundedByTheJobsOwnCaps:
    """Not by a constant. A profile allowing five screenshots has no business
    producing forty, and the schema should say so in the profile's terms."""

    def test_more_redirects_than_the_profile_allows(self) -> None:
        chain = [
            {"url": f"http://x/{i}", "status": 302} for i in range(STANDARD.max_redirects + 5)
        ]
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(redirect_chain=chain), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.too_many_items

    def test_one_over_the_cap_is_allowed_as_evidence_the_cap_was_hit(self) -> None:
        chain = [
            {"url": f"http://x/{i}", "status": 302} for i in range(STANDARD.max_redirects + 1)
        ]
        result = validate_result(valid_payload(redirect_chain=chain), caps=STANDARD)
        assert len(result.redirect_chain) == STANDARD.max_redirects + 1

    def test_more_console_lines_than_the_profile_allows(self) -> None:
        lines = ["x"] * (STANDARD.max_console_lines + 1)
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(console_lines=lines), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.too_many_items


class TestTheStatusVocabularyIsClosed:
    @pytest.mark.parametrize("status", ["ok", "COMPLETE", "malicious", "success", "unknown"])
    def test_an_invented_status(self, status: str) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(status=status), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.unknown_status


class TestSchemaVersionMustMatch:
    @pytest.mark.parametrize("version", [0, 2, "1", None, -1])
    def test_a_version_this_supervisor_does_not_speak(self, version: Any) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(schema_version=version), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.schema_version_mismatch


class TestNulBytesAreRefusedEverywhere:
    """JSON permits `\\u0000`; a C string at the far end of a syscall does not.

    A value whose Python length and whose effective length differ is a value
    that means two things, which is the entire mechanism behind a NUL bypass.
    """

    @pytest.mark.parametrize(
        ("key", "value"),
        [
            ("final_url", "http://x/\x00.png"),
            ("page_title", "title\x00"),
            ("error", "\x00"),
        ],
    )
    def test_a_nul_in_a_string_field(self, key: str, value: str) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(**{key: value}), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.embedded_nul

    def test_a_nul_in_a_console_line(self) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(console_lines=["a\x00b"]), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.embedded_nul


class TestTheParserSurvivesHostileBytes:
    """SR-SUP-03's "never a crash" clause, asserted against the *decoder* rather
    than the validator: these inputs are refused before an object exists."""

    def test_not_json_at_all(self) -> None:
        with pytest.raises(ResultRejected) as caught:
            load_result_bytes(b"<html>this is not json</html>")
        assert caught.value.rejection is ResultRejection.not_json

    def test_invalid_utf8(self) -> None:
        with pytest.raises(ResultRejected) as caught:
            load_result_bytes(b"\xff\xfe\x00garbage")
        assert caught.value.rejection is ResultRejection.not_json

    def test_a_json_scalar_is_not_a_result(self) -> None:
        with pytest.raises(ResultRejected) as caught:
            validate_result(load_result_bytes(b'"just a string"'), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.not_an_object

    def test_an_oversized_document_is_refused_before_parsing(self) -> None:
        """The cap has to come first. Parsing 2 GB to discover it is too large
        is the denial of service the cap exists to prevent."""
        oversized = b'{"a":"' + b"x" * MAX_RESULT_JSON_BYTES + b'"}'
        with pytest.raises(ResultRejected) as caught:
            load_result_bytes(oversized)
        assert caught.value.rejection is ResultRejection.too_large

    def test_deeply_nested_json_does_not_overflow_the_stack(self) -> None:
        """SPEC.md §6.4's T row names 10⁶ nesting levels. CPython's decoder
        recurses, and an unhandled RecursionError takes the supervisor with it —
        so the depth is caught and turned into a rejection."""
        depth = 200_000
        payload = b"[" * depth + b"]" * depth
        with pytest.raises(ResultRejected) as caught:
            load_result_bytes(payload)
        assert caught.value.rejection is ResultRejection.nesting_too_deep

    def test_a_huge_number_does_not_hang_the_parser(self) -> None:
        """Python 3.11+ caps int/str conversion; this asserts the cap is not
        being defeated by the field being an int rather than a string."""
        payload = json.dumps(
            valid_payload(redirect_chain=[{"url": "http://x/", "status": 10**80}])
        )
        with pytest.raises(ResultRejected) as caught:
            validate_result(load_result_bytes(payload.encode()), caps=STANDARD)
        assert caught.value.rejection is ResultRejection.value_out_of_range
