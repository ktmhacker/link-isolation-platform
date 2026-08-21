"""One detonation, end to end — SPEC.md §4 (SUP-1), §5 steps 6-9.

    lease → materialise → launch → hold the clock → collect → validate → bind → tear down

**Binding is structural, not checked** (SR-SUP-08). The requirement says the
supervisor must bind results to the job it launched and ignore identity fields
in the result. There is no ignoring step in this file, and no comparison of a
claimed id against an expected one, because
:class:`ilip.detonation.contract.ValidatedResult` has no identity fields to
compare — a result cannot claim to be another submission because the schema
gives it nowhere to put the claim. :class:`DetonationRecord` gets its ids from
``descriptor``, which this module constructed, so the binding is a fact about
the code path rather than a check that could be forgotten.

**Teardown is unconditional.** The job directory and the container are removed
in ``finally`` blocks, on every path including the ones where collection raised.
SR-DET-12 asks that no state persist between detonations, and the way that
requirement fails in practice is not a missing feature — it is an early
``return`` on an error path that skips the cleanup.

**What M5 stops short of.** MILESTONES.md scopes the artifact upload and the
evidence-bundle DB write to M6, where the evidence tables are defined. This
module therefore ends at a validated, bound :class:`DetonationRecord` and hands
it to an :class:`EvidenceSink`. The seam is deliberate: everything hostile has
already been through the strict parser by the time the sink is called, so M6
wires MinIO and Postgres to an input that is already trustworthy.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ilip.core.logging import get_logger
from ilip.detonation.caps import CapsProfile, UnknownCapsProfile, resolve_caps
from ilip.detonation.contract import (
    JobDescriptor,
    ResultRejected,
    ResultRejection,
    load_result_bytes,
    validate_result,
)
from ilip.egress.tokens import issue_token
from ilip.supervisor.alerts import AlertSink, SecurityAlert, StructlogAlertSink
from ilip.supervisor.collector import (
    CollectedResult,
    DirectoryBudget,
    collect_artifacts,
    read_result_json,
    survey_directory,
)
from ilip.supervisor.isolation import (
    IsolationClass,
    IsolationReport,
    classify_runtime,
    enforce_minimum,
)
from ilip.supervisor.jobdir import create_job_dir, destroy_job_dir, write_job_descriptor
from ilip.supervisor.runner import SandboxRunner, SandboxSpec

__all__ = [
    "DetonationRecord",
    "EvidenceSink",
    "NullEvidenceSink",
    "Supervisor",
    "SupervisorConfig",
]

_log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class SupervisorConfig:
    """Everything the supervisor needs to launch one sandbox."""

    image: str
    network: str
    job_root: Path
    #: The same directory as the daemon sees it. Equal to ``job_root`` when the
    #: supervisor runs on the host — see :mod:`ilip.supervisor.jobdir`.
    job_root_host: Path
    #: SR-DET-07. The external wall clock. Deliberately not the sandbox's own
    #: page timeout: that one is a request, this one is enforcement.
    #:
    #: It has to exceed the sandbox's *own* worst case with room to spare, or
    #: the kill fires before the caps ever bind and every full-length run looks
    #: like a timeout. That worst case is `page_timeout_seconds * max_page_loads`
    #: — 100s for the standard profile — plus browser launch and the capture
    #: pass. 180s leaves margin for both.
    #: `tests/unit/detonation/test_sr_det_09_caps.py` pins the relationship, so
    #: widening a caps profile without widening this fails the suite rather than
    #: quietly making every deep redirect chain unanalysable.
    timeout_seconds: float = 180.0
    min_isolation_class: IsolationClass = IsolationClass.standard_hardened
    egress_proxy_url: str | None = None
    egress_token_secret: str | None = None
    egress_token_ttl_seconds: int = 900
    memory: str = "1g"
    cpus: str = "1.0"
    pids_limit: int = 256
    tmpfs_size: str = "256m"
    seccomp_profile: str | None = None


@dataclass(frozen=True, slots=True)
class DetonationRecord:
    """A validated result, bound to the job the supervisor launched.

    Every identity field here came from the descriptor this process wrote. None
    of them came from the sandbox.
    """

    submission_id: str
    trace_id: str
    job_id: str
    status: str
    isolation: IsolationReport
    caps_profile: str
    timed_out: bool
    exit_code: int | None
    collected: CollectedResult | None = None
    rejection: ResultRejection | None = None
    error: str | None = None
    started_at: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))
    finished_at: dt.datetime | None = None

    @property
    def succeeded(self) -> bool:
        return self.status == "complete" and self.rejection is None


class EvidenceSink(Protocol):
    """Where a finished record goes. M6 replaces the null one with MinIO + DB."""

    async def store(self, record: DetonationRecord) -> None: ...


class NullEvidenceSink:
    """Records nothing, keeps the last record. The M5 default, and the test double."""

    def __init__(self) -> None:
        self.records: list[DetonationRecord] = []

    async def store(self, record: DetonationRecord) -> None:
        self.records.append(record)


class Supervisor:
    """Runs detonations. One instance per process; one call per submission."""

    def __init__(
        self,
        config: SupervisorConfig,
        runner: SandboxRunner,
        *,
        evidence: EvidenceSink | None = None,
        alerts: AlertSink | None = None,
    ) -> None:
        self._config = config
        self._runner = runner
        self._evidence = evidence or NullEvidenceSink()
        self._alerts = alerts or StructlogAlertSink()

    async def detonate(
        self, *, submission_id: str, url: str, trace_id: str, caps_profile: str = "standard"
    ) -> DetonationRecord:
        """Run one submission and return a bound record. Never raises for a
        hostile result — that is a record with a ``rejection`` on it."""
        try:
            caps = resolve_caps(caps_profile)
        except UnknownCapsProfile as exc:
            return self._refuse(submission_id, trace_id, "unknown_caps_profile", str(exc))

        paths = create_job_dir(self._config.job_root, host_root=self._config.job_root_host)
        started = dt.datetime.now(dt.UTC)
        try:
            descriptor = JobDescriptor(
                submission_id=submission_id,
                url=url,
                trace_id=trace_id,
                caps=caps.name,
                egress_token=self._mint_egress_token(paths.job_id, trace_id),
            )
            write_job_descriptor(paths, descriptor)

            spec = self._build_spec(paths)
            outcome = await self._runner.run(spec, timeout_seconds=self._config.timeout_seconds)

            isolation_class = classify_runtime(outcome.runtime_name)
            # SR-DET-14, checked against what the run *actually* got rather than
            # against what the host advertised before it started. A daemon can
            # be reconfigured between the two.
            enforce_minimum(isolation_class, self._config.min_isolation_class)

            record = self._collect(
                paths=paths,
                descriptor=descriptor,
                caps=caps,
                isolation=IsolationReport(
                    isolation_class=isolation_class,
                    runtime_name=outcome.runtime_name or "unknown",
                ),
                timed_out=outcome.timed_out,
                exit_code=outcome.exit_code,
                started=started,
            )
        finally:
            # SR-DET-12. Unconditional, including on the paths where collection
            # raised, because a job directory that outlives its job is state
            # crossing between detonations.
            destroy_job_dir(paths)

        await self._evidence.store(record)
        return record

    def _collect(
        self,
        *,
        paths: Any,
        descriptor: JobDescriptor,
        caps: CapsProfile,
        isolation: IsolationReport,
        timed_out: bool,
        exit_code: int | None,
        started: dt.datetime,
    ) -> DetonationRecord:
        budget = DirectoryBudget.for_caps(caps)
        base = {
            "submission_id": descriptor.submission_id,
            "trace_id": descriptor.trace_id,
            "job_id": paths.job_id,
            "caps_profile": caps.name,
            "timed_out": timed_out,
            "exit_code": exit_code,
            "started_at": started,
            "finished_at": dt.datetime.now(dt.UTC),
        }
        try:
            # SR-SUP-06: the survey opens nothing and happens first.
            survey_directory(paths.local_out, budget)
            raw = read_result_json(paths.local_out)
            payload = load_result_bytes(raw)
            validated = validate_result(payload, caps=caps)
            collected = collect_artifacts(paths.local_out, validated, budget)
        except ResultRejected as exc:
            # SR-SUP-11. A security alert, not a routine error.
            self._alerts.emit(
                SecurityAlert(
                    kind="result_rejected",
                    reason=exc.rejection.value,
                    submission_id=descriptor.submission_id,
                    trace_id=descriptor.trace_id,
                    job_id=paths.job_id,
                    detail=exc.detail[:200],
                )
            )
            return DetonationRecord(
                status="failed", isolation=isolation, rejection=exc.rejection, **base
            )
        except OSError as exc:
            return DetonationRecord(
                status="failed",
                isolation=isolation,
                error=f"result unreadable: {type(exc).__name__}",
                **base,
            )

        if collected.missing_claims:
            # A claim naming a file that was not there, was a symlink, or was
            # not a regular file. The collector already refused it; this is what
            # makes the refusal visible.
            self._alerts.emit(
                SecurityAlert(
                    kind="artifact_claim_unresolvable",
                    reason="missing_or_refused",
                    submission_id=descriptor.submission_id,
                    trace_id=descriptor.trace_id,
                    job_id=paths.job_id,
                    detail=",".join(collected.missing_claims)[:200],
                )
            )

        isolation = IsolationReport(
            isolation_class=isolation.isolation_class,
            runtime_name=isolation.runtime_name,
            self_report=collected.result.isolation_self_report,
        )
        if not isolation.corroborated:
            self._alerts.emit(
                SecurityAlert(
                    kind="isolation_self_report_disagrees",
                    reason="runtime_mismatch",
                    submission_id=descriptor.submission_id,
                    trace_id=descriptor.trace_id,
                    job_id=paths.job_id,
                    detail=f"daemon={isolation.runtime_name}",
                )
            )

        status = (
            "complete" if collected.result.status == "complete" and not timed_out else "failed"
        )
        return DetonationRecord(status=status, isolation=isolation, collected=collected, **base)

    def _build_spec(self, paths: Any) -> SandboxSpec:
        environment_extra: list[tuple[str, str]] = []
        if self._config.egress_proxy_url:
            environment_extra.append(("ILIP_EGRESS_PROXY_URL", self._config.egress_proxy_url))
        return SandboxSpec(
            image=self._config.image,
            job_dir=paths.host_in,
            out_dir=paths.host_out,
            container_name=f"ilip-det-{paths.job_id[:12]}",
            network=self._config.network,
            memory=self._config.memory,
            cpus=self._config.cpus,
            pids_limit=self._config.pids_limit,
            tmpfs_size=self._config.tmpfs_size,
            seccomp_profile=self._config.seccomp_profile,
            labels=(("ilip.role", "detonation"), ("ilip.job", paths.job_id)),
            environment_extra=tuple(environment_extra),
        )

    def _mint_egress_token(self, job_id: str, trace_id: str) -> str | None:
        """One token per job, expiring with it.

        ``None`` when no signing key is configured, which means the sandbox gets
        no egress at all — the gateway refuses every request (SR-EGW-11). That
        is the correct failure: no analysis rather than unauthenticated egress.
        """
        secret = self._config.egress_token_secret
        if not secret:
            return None
        return issue_token(
            secret=secret,
            job_id=job_id,
            trace_id=trace_id,
            ttl=dt.timedelta(seconds=self._config.egress_token_ttl_seconds),
        )

    def _refuse(
        self, submission_id: str, trace_id: str, reason: str, detail: str
    ) -> DetonationRecord:
        self._alerts.emit(
            SecurityAlert(
                kind="job_refused",
                reason=reason,
                submission_id=submission_id,
                trace_id=trace_id,
                job_id="",
                detail=detail[:200],
            )
        )
        return DetonationRecord(
            submission_id=submission_id,
            trace_id=trace_id,
            job_id="",
            status="failed",
            isolation=IsolationReport(
                isolation_class=self._config.min_isolation_class, runtime_name="not-launched"
            ),
            caps_profile="",
            timed_out=False,
            exit_code=None,
            error=detail,
            finished_at=dt.datetime.now(dt.UTC),
        )
