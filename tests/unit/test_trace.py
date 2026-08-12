"""Trace identity (SR-OBS-01).

The security property under test is narrow and specific: a trace ID is either a
well-formed 32-character lowercase hex string or it is replaced. It is never
normalised, truncated, or escaped into shape — one representation means there is
no second representation for an attacker to smuggle content through.
"""

from __future__ import annotations

import pytest

from ilip.core.trace import (
    bind_trace_id,
    clear_trace_context,
    current_trace_id,
    is_valid_trace_id,
    new_trace_id,
    sanitise_trace_id,
)


class TestGeneration:
    def test_new_trace_id_is_canonical(self) -> None:
        assert is_valid_trace_id(new_trace_id())

    def test_ids_are_unique(self) -> None:
        assert len({new_trace_id() for _ in range(1000)}) == 1000


class TestValidation:
    @pytest.mark.parametrize(
        "value",
        [
            None,
            "",
            "   ",
            "not-a-trace-id",
            "A1B2C3D4E5F60718293A4B5C6D7E8F90",  # uppercase hex  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
            "a1b2c3d4-e5f6-0718-293a-4b5c6d7e8f90",  # canonical UUID form
            "a" * 31,
            "a" * 33,
            "a" * 32 + " ",
            " " + "a" * 32,
            "a" * 32 + "\n",  # trailing newline: \Z, not $, is why this fails
            "0123456789abcdef0123456789abcdeg",  # 'g' is not hex
        ],
    )
    def test_malformed_values_are_rejected(self, value: str | None) -> None:
        assert is_valid_trace_id(value) is False

    def test_wellformed_value_is_accepted(self) -> None:
        assert is_valid_trace_id("a1b2c3d4e5f60718293a4b5c6d7e8f90") is True

    def test_newline_cannot_be_smuggled_through(self) -> None:
        """A trace ID reaches the log as a field value. Accepting an embedded
        newline would let a caller forge additional log lines."""
        injected = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nevent: forged"
        assert is_valid_trace_id(injected) is False
        assert "\n" not in sanitise_trace_id(injected)


class TestSanitisation:
    def test_valid_input_is_preserved(self) -> None:
        supplied = "a1b2c3d4e5f60718293a4b5c6d7e8f90"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        assert sanitise_trace_id(supplied) == supplied

    @pytest.mark.parametrize("value", [None, "", "bogus", "A" * 32, "../../etc/passwd"])
    def test_invalid_input_yields_a_fresh_canonical_id(self, value: str | None) -> None:
        result = sanitise_trace_id(value)
        assert result != value
        assert is_valid_trace_id(result)


class TestContextBinding:
    def teardown_method(self) -> None:
        clear_trace_context()

    def test_bound_id_is_readable(self) -> None:
        trace_id = new_trace_id()
        bind_trace_id(trace_id)
        assert current_trace_id() == trace_id

    def test_no_id_bound_reads_as_none(self) -> None:
        clear_trace_context()
        assert current_trace_id() is None

    def test_clearing_removes_the_id(self) -> None:
        bind_trace_id(new_trace_id())
        clear_trace_context()
        assert current_trace_id() is None

    def test_rebinding_replaces_rather_than_accumulates(self) -> None:
        first, second = new_trace_id(), new_trace_id()
        bind_trace_id(first)
        bind_trace_id(second)
        assert current_trace_id() == second
