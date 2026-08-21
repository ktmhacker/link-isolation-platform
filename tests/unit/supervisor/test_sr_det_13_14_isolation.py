"""SR-DET-13 and SR-DET-14 — isolation is measured, recorded, and fail-closed.

    SR-DET-13 — The isolation class actually used MUST be detected and recorded
    on every evidence bundle and shown in the UI/API.
    SR-DET-14 — A deployment MUST support a configurable `min_isolation_class`;
    if unmet, detonation MUST fail closed. Config test: require `gvisor` on a
    runc-only host ⇒ jobs rejected with a clear error, not silently downgraded.

SPEC.md §11.1 is explicit that the baseline is the floor and gVisor is depth, so
these tests are as much about the *recording* as the enforcement: the failure
mode being closed here is not "we ran with weaker isolation", it is "we ran with
weaker isolation and the evidence does not say so".
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from ilip.supervisor.alerts import RecordingAlertSink
from ilip.supervisor.isolation import (
    ISOLATION_ORDER,
    IsolationClass,
    IsolationReport,
    IsolationUnavailable,
    classify_runtime,
    classify_self_report,
    enforce_minimum,
)
from ilip.supervisor.runner import RunOutcome
from ilip.supervisor.service import Supervisor
from tests.unit.supervisor.conftest import FakeRunner, write_result
from tests.unit.supervisor.test_sr_sup_03_result_schema import valid_payload

pytestmark = pytest.mark.security


class TestRuntimeClassification:
    @pytest.mark.parametrize(
        ("runtime", "expected"),
        [
            ("runc", IsolationClass.standard_hardened),
            ("crun", IsolationClass.standard_hardened),
            ("runsc", IsolationClass.gvisor),
            ("runsc-kvm", IsolationClass.gvisor),
            ("kata-runtime", IsolationClass.microvm),
            ("firecracker", IsolationClass.microvm),
            ("RunC", IsolationClass.standard_hardened),
            ("  runsc  ", IsolationClass.gvisor),
        ],
    )
    def test_a_known_runtime_maps_to_its_class(
        self, runtime: str, expected: IsolationClass
    ) -> None:
        assert classify_runtime(runtime) is expected

    @pytest.mark.parametrize("runtime", [None, "", "some-new-runtime", "unknown"])
    def test_an_unrecognised_runtime_falls_to_the_baseline(self, runtime: str | None) -> None:
        """Not to the strongest class. An unrecognised name is not evidence of
        stronger isolation, and guessing upward would overstate containment on
        the one record an analyst uses to judge it."""
        assert classify_runtime(runtime) is IsolationClass.standard_hardened


class TestTheOrderIsStrengthNotAlphabet:
    def test_gvisor_outranks_the_baseline(self) -> None:
        """`StrEnum` compares alphabetically, and `"gvisor" < "standard-hardened"`
        is true — so a comparison on the enum would make the policy check
        silently backwards. This pins the explicit order."""
        assert IsolationClass.gvisor.value < IsolationClass.standard_hardened.value
        assert ISOLATION_ORDER.index(IsolationClass.gvisor) > ISOLATION_ORDER.index(
            IsolationClass.standard_hardened
        )

    def test_every_class_is_ordered(self) -> None:
        assert set(ISOLATION_ORDER) == set(IsolationClass)


class TestMinimumIsolationFailsClosed:
    """SR-DET-14's named case: require gVisor on a runc-only host."""

    def test_requiring_gvisor_on_runc_is_refused(self) -> None:
        with pytest.raises(IsolationUnavailable) as caught:
            enforce_minimum(IsolationClass.standard_hardened, IsolationClass.gvisor)
        message = str(caught.value)
        # "A clear error", per the requirement: an operator has to be able to
        # act on it, which means both classes have to appear.
        assert "gvisor" in message
        assert "standard-hardened" in message

    def test_requiring_microvm_on_gvisor_is_refused(self) -> None:
        with pytest.raises(IsolationUnavailable):
            enforce_minimum(IsolationClass.gvisor, IsolationClass.microvm)

    @pytest.mark.parametrize(
        ("actual", "minimum"),
        [
            (IsolationClass.standard_hardened, IsolationClass.standard_hardened),
            (IsolationClass.gvisor, IsolationClass.standard_hardened),
            (IsolationClass.microvm, IsolationClass.gvisor),
            (IsolationClass.microvm, IsolationClass.microvm),
        ],
    )
    def test_meeting_or_exceeding_the_minimum_is_allowed(
        self, actual: IsolationClass, minimum: IsolationClass
    ) -> None:
        enforce_minimum(actual, minimum)

    async def test_the_supervisor_refuses_the_job_rather_than_downgrading(
        self, make_supervisor: Callable[..., Supervisor]
    ) -> None:
        """The end-to-end shape of SR-DET-14: a gVisor-only deployment on a runc
        host does not quietly produce a standard-hardened bundle."""
        supervisor = make_supervisor(
            FakeRunner(lambda out: write_result(out, valid_payload()), runtime_name="runc"),
            min_isolation_class=IsolationClass.gvisor,
        )
        with pytest.raises(IsolationUnavailable):
            await supervisor.detonate(submission_id="s", url="http://x/", trace_id="t")

    async def test_the_job_directory_is_still_torn_down_when_isolation_is_refused(
        self, make_supervisor: Callable[..., Supervisor], job_root: Path
    ) -> None:
        supervisor = make_supervisor(
            FakeRunner(lambda out: write_result(out, valid_payload()), runtime_name="runc"),
            min_isolation_class=IsolationClass.gvisor,
        )
        with pytest.raises(IsolationUnavailable):
            await supervisor.detonate(submission_id="s", url="http://x/", trace_id="t")
        assert list(job_root.iterdir()) == []


class TestTheClassIsRecordedOnEveryRecord:
    """SR-DET-13. Recorded on *every* bundle, not only the interesting ones."""

    async def test_the_record_carries_the_class_and_the_runtime_name(
        self, make_supervisor: Callable[..., Supervisor]
    ) -> None:
        supervisor = make_supervisor(
            FakeRunner(lambda out: write_result(out, valid_payload()), runtime_name="runc")
        )
        record = await supervisor.detonate(submission_id="s", url="http://x/", trace_id="t")
        assert record.isolation.isolation_class is IsolationClass.standard_hardened
        # The verbatim name too, so an unrecognised runtime is visible rather
        # than flattened into the baseline it mapped to.
        assert record.isolation.runtime_name == "runc"

    async def test_an_unknown_runtime_is_recorded_verbatim(
        self, make_supervisor: Callable[..., Supervisor]
    ) -> None:
        supervisor = make_supervisor(
            FakeRunner(
                lambda out: write_result(out, valid_payload()), runtime_name="exotic-runtime"
            )
        )
        record = await supervisor.detonate(submission_id="s", url="http://x/", trace_id="t")
        assert record.isolation.isolation_class is IsolationClass.standard_hardened
        assert record.isolation.runtime_name == "exotic-runtime"

    async def test_a_failed_run_still_records_its_isolation(
        self, make_supervisor: Callable[..., Supervisor]
    ) -> None:
        """The class belongs on the record whatever happened to the page —
        otherwise the bundles that most need explaining are the ones without it."""

        def behaviour(out_dir: Path) -> RunOutcome:
            write_result(out_dir, valid_payload(status="failed", error="Timeout"))
            return RunOutcome(
                container_id="c", exit_code=3, timed_out=False, runtime_name="runc"
            )

        supervisor = make_supervisor(FakeRunner(behaviour))
        record = await supervisor.detonate(submission_id="s", url="http://x/", trace_id="t")
        assert record.status == "failed"
        assert record.isolation.isolation_class is IsolationClass.standard_hardened


class TestTheSandboxsSelfReportCorroborates:
    """Two independent views, and a disagreement is recorded as a disagreement."""

    @pytest.mark.parametrize(
        ("self_report", "expected"),
        [
            ("Linux version 6.1.0-generic", IsolationClass.standard_hardened),
            ("Linux version 4.4.0 #1 SMP gVisor", IsolationClass.gvisor),
            ("... runsc ...", IsolationClass.gvisor),
            ("kata-agent", IsolationClass.microvm),
        ],
    )
    def test_the_kernel_string_is_classified(
        self, self_report: str, expected: IsolationClass
    ) -> None:
        assert classify_self_report(self_report) is expected

    def test_a_missing_self_report_is_not_a_contradiction(self) -> None:
        """A sandbox killed before it wrote one is a normal outcome for a hostile
        page, and treating silence as disagreement would alert on every timeout."""
        report = IsolationReport(
            isolation_class=IsolationClass.standard_hardened,
            runtime_name="runc",
            self_report=None,
        )
        assert report.corroborated is True

    def test_agreement_corroborates(self) -> None:
        report = IsolationReport(
            isolation_class=IsolationClass.standard_hardened,
            runtime_name="runc",
            self_report="Linux version 6.1.0",
        )
        assert report.corroborated is True

    def test_disagreement_is_visible(self) -> None:
        """The daemon says runc; the sandbox says it is under gVisor. One of them
        is wrong and the platform should not pick a winner silently."""
        report = IsolationReport(
            isolation_class=IsolationClass.standard_hardened,
            runtime_name="runc",
            self_report="Linux version 4.4.0 gVisor",
        )
        assert report.corroborated is False

    async def test_a_disagreement_raises_an_alert(
        self, make_supervisor: Callable[..., Supervisor], alerts: RecordingAlertSink
    ) -> None:
        def behaviour(out_dir: Path) -> None:
            write_result(
                out_dir,
                valid_payload(isolation_self_report="Linux version 4.4.0 gVisor"),
            )

        supervisor = make_supervisor(FakeRunner(behaviour, runtime_name="runc"))
        await supervisor.detonate(submission_id="s", url="http://x/", trace_id="t")
        assert "isolation_self_report_disagrees" in alerts.kinds()
