"""SR-DET-09 — the caps, and who is allowed to choose them.

    Caps MUST be enforced on: redirects (default 15), page loads (default 5),
    total downloaded bytes (default 25 MB), single response bytes, screenshots
    (default 5), console lines.

The requirement names four defaults explicitly, so those are pinned as numbers.
The other two are pinned as "present and finite", because the requirement does
not name a value and inventing one here would put a number in a test that the
spec never agreed to.

The behavioural half — fixture pages that actually exercise each cap — is M6's,
where the fixture corpus lives. What this file establishes is the part that has
to be true *before* a hostile page is ever loaded: that the numbers exist, that
they are chosen supervisor-side, and that a job cannot widen them.
"""

from __future__ import annotations

import dataclasses

import pytest

from ilip.detonation.caps import (
    CAPS_PROFILES,
    STANDARD,
    CapsProfile,
    UnknownCapsProfile,
    resolve_caps,
)
from ilip.supervisor.collector import DirectoryBudget

pytestmark = pytest.mark.security


class TestTheDefaultsAreTheOnesTheSpecNames:
    def test_redirects_default_to_fifteen(self) -> None:
        assert STANDARD.max_redirects == 15

    def test_page_loads_default_to_five(self) -> None:
        assert STANDARD.max_page_loads == 5

    def test_total_download_bytes_default_to_25_mb(self) -> None:
        assert STANDARD.max_total_download_bytes == 25 * 1024 * 1024

    def test_screenshots_default_to_five(self) -> None:
        assert STANDARD.max_screenshots == 5

    @pytest.mark.parametrize("cap", ["max_response_bytes", "max_console_lines"])
    def test_the_unnamed_caps_are_present_and_finite(self, cap: str) -> None:
        value = getattr(STANDARD, cap)
        assert isinstance(value, int)
        assert 0 < value < 10**9


class TestCapsAreChosenBySomethingTheJobCannotInfluence:
    """A profile *name* travels on the queue; the numbers live in the code.

    If the payload carried the numbers, whatever wrote the job could widen them
    and the component being constrained would be reading its constraints from a
    message it might have influenced.
    """

    def test_the_queue_job_carries_a_name_not_numbers(self) -> None:
        from ilip.intake.queue import JOB_FIELDS

        assert "caps_profile" in JOB_FIELDS
        for numeric in ("max_redirects", "max_screenshots", "timeout", "limits"):
            assert numeric not in JOB_FIELDS

    def test_an_unknown_profile_is_refused_not_defaulted(self) -> None:
        """Fail-closed. A job naming a profile that does not exist is either a
        version skew or a forged payload, and quietly resolving it to `standard`
        would run the job under limits nobody chose."""
        with pytest.raises(UnknownCapsProfile, match="no such caps profile"):
            resolve_caps("generous")

    @pytest.mark.parametrize("name", ["", "STANDARD", "standard ", "../standard", "None"])
    def test_near_misses_are_refused_too(self, name: str) -> None:
        with pytest.raises(UnknownCapsProfile):
            resolve_caps(name)

    def test_the_known_profile_resolves(self) -> None:
        assert resolve_caps("standard") is STANDARD

    def test_profiles_are_frozen(self) -> None:
        """A cap that can be mutated after the launch decision is a cap that can
        be mutated by whatever the launch loaded."""
        with pytest.raises(dataclasses.FrozenInstanceError):
            STANDARD.max_redirects = 999  # type: ignore[misc]

    def test_stage_one_ships_exactly_one_profile(self) -> None:
        """Every additional profile is another combination the fixture corpus has
        to prove, and an unproven cap has never been observed to hold."""
        assert set(CAPS_PROFILES) == {"standard"}


class TestTheSandboxAndTheCollectorAgree:
    """The caps the sandbox writes under and the budget the collector reads under
    are two numbers that must be chosen together — otherwise a job that obeys its
    caps perfectly still fails at collection, every time."""

    def test_the_collector_budget_admits_everything_the_profile_allows(self) -> None:
        budget = DirectoryBudget.for_caps(STANDARD)
        assert budget.max_total_bytes >= STANDARD.result_bytes_ceiling()
        assert budget.max_file_bytes >= STANDARD.max_response_bytes
        assert budget.max_files > STANDARD.max_screenshots

    def test_a_widened_profile_widens_the_budget_with_it(self) -> None:
        wide = CapsProfile(name="wide", max_screenshots=50, max_response_bytes=64 * 1024 * 1024)
        budget = DirectoryBudget.for_caps(wide)
        assert budget.max_files > wide.max_screenshots
        assert budget.max_file_bytes == wide.max_response_bytes

    def test_the_result_ceiling_accounts_for_screenshots_and_downloads(self) -> None:
        ceiling = STANDARD.result_bytes_ceiling()
        assert ceiling > STANDARD.max_total_download_bytes
        assert ceiling > STANDARD.max_screenshots * 1024 * 1024


def _default_outer_timeout() -> float:
    """The supervisor's shipped wall clock, read off a default-constructed
    config rather than out of `__dataclass_fields__` — the same number, but
    obtained the way a deployment obtains it."""
    from pathlib import Path

    from ilip.supervisor.service import SupervisorConfig

    return SupervisorConfig(
        image="i", network="n", job_root=Path("/tmp"), job_root_host=Path("/tmp")
    ).timeout_seconds


class TestThePageTimeoutIsTheInnerClock:
    """SR-DET-07's outer kill is the supervisor's. This one is the sandbox trying
    to finish tidily first, so the common case produces evidence not a corpse."""

    def test_the_sandbox_timeout_is_shorter_than_the_supervisors_default(self) -> None:
        outer = _default_outer_timeout()
        assert STANDARD.page_timeout_seconds < outer

    def test_the_inner_budget_cannot_exceed_the_outer_kill(self) -> None:
        """`page_timeout * max_page_loads` is the sandbox's own worst case. If it
        exceeded the supervisor's clock, every full-length run would be killed
        mid-capture and the caps would never be the thing that stopped it."""
        outer = _default_outer_timeout()
        inner_worst_case = STANDARD.page_timeout_seconds * STANDARD.max_page_loads
        assert inner_worst_case <= outer
