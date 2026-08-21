"""A supervisor driving a fake sandbox.

The fake writes whatever result the test wants into the out directory, which is
the only thing a real sandbox can do to the control plane anyway (SPEC.md §3.2).
That makes it a faithful stand-in for exactly the surface these tests are about:
the container's *hardening* is asserted against
:meth:`ilip.supervisor.runner.SandboxSpec.docker_argv` in ``tests/security`` and
against a real kernel in ``tests/integration``, so nothing here is standing in
for a control that is only proven by a fake.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ilip.supervisor.alerts import RecordingAlertSink
from ilip.supervisor.runner import RunOutcome, SandboxSpec
from ilip.supervisor.service import Supervisor, SupervisorConfig

__all__ = ["FakeRunner"]


class FakeRunner:
    """Runs a callback instead of a container.

    ``behaviour`` receives the out directory and returns the outcome the daemon
    would have reported. Anything it writes there is what the collector will
    find, which is the whole attack surface being exercised.
    """

    def __init__(
        self,
        behaviour: Callable[[Path], RunOutcome | None] | None = None,
        *,
        runtime_name: str = "runc",
    ) -> None:
        self.behaviour = behaviour
        self.runtime_name = runtime_name
        self.specs: list[SandboxSpec] = []
        self.timeouts: list[float] = []

    async def run(self, spec: SandboxSpec, *, timeout_seconds: float) -> RunOutcome:
        self.specs.append(spec)
        self.timeouts.append(timeout_seconds)
        outcome: RunOutcome | None = None
        if self.behaviour is not None:
            outcome = self.behaviour(Path(spec.out_dir))
        if outcome is not None:
            return outcome
        return RunOutcome(
            container_id="fake-container",
            exit_code=0,
            timed_out=False,
            runtime_name=self.runtime_name,
        )


def write_result(out_dir: Path, payload: dict[str, Any]) -> None:
    """Put a result where the collector will look for it."""
    (out_dir / "result.json").write_text(json.dumps(payload), encoding="utf-8")


@pytest.fixture
def job_root(tmp_path: Path) -> Path:
    root = tmp_path / "jobs"
    root.mkdir()
    return root


@pytest.fixture
def alerts() -> RecordingAlertSink:
    return RecordingAlertSink()


@pytest.fixture
def make_supervisor(job_root: Path, alerts: RecordingAlertSink) -> Callable[..., Supervisor]:
    def build(runner: Any, **overrides: Any) -> Supervisor:
        config = SupervisorConfig(
            image="ilip-detonation:test",
            network="ilip_detonation",
            job_root=job_root,
            job_root_host=job_root,
            **overrides,
        )
        return Supervisor(config, runner, alerts=alerts)

    return build
