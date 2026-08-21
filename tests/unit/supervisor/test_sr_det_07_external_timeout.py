"""SR-DET-07 — the wall clock is enforced from outside and kills regardless.

    A hard wall-clock timeout MUST be enforced **from outside** the sandbox and
    MUST kill the container regardless of its internal state. Test with a page
    that blocks the event loop forever; container is destroyed within timeout +
    grace.

The page that blocks forever is an integration concern and lives in
``tests/integration/test_m5_detonation.py``. What is tested *here* is the
mechanism that makes it survivable: that the supervisor's clock does not depend
on the container ever responding, that expiry produces SIGKILL rather than a
polite request, and that the container is removed on every path.

The runner is driven against a **fake ``docker`` binary** — a shell script that
records its arguments and can be told to hang on ``wait``. That is a real
subprocess with real timing, so the async timeout, the kill, and the ordering of
teardown are all genuinely exercised; only the daemon is absent. The kernel-level
half is asserted against a real container in the integration suite.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from ilip.supervisor.runner import DockerCliRunner, SandboxSpec

pytestmark = pytest.mark.security


FAKE_DOCKER = """#!/bin/sh
# Records every invocation, one line per call, then behaves as told.
echo "$@" >> "$CALL_LOG"
case "$1" in
  run)     echo "container-abc123" ;;
  wait)    if [ -n "$HANG" ]; then sleep 300; else echo "${EXIT_CODE:-0}"; fi ;;
  kill)    echo killed ;;
  inspect) echo "${INSPECT_VALUE:-runc}" ;;
  logs)    echo "sandbox stderr" ;;
  rm)      echo removed ;;
esac
exit 0
"""


@pytest.fixture
def fake_docker(tmp_path: Path) -> Path:
    script = tmp_path / "fake-docker"
    script.write_text(FAKE_DOCKER)
    script.chmod(script.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return script


@pytest.fixture
def call_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    log = tmp_path / "calls.log"
    log.touch()
    monkeypatch.setenv("CALL_LOG", str(log))
    return log


def spec_for(tmp_path: Path) -> SandboxSpec:
    job_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    job_dir.mkdir(exist_ok=True)
    out_dir.mkdir(exist_ok=True)
    return SandboxSpec(
        image="ilip-detonation:test",
        job_dir=job_dir,
        out_dir=out_dir,
        container_name="ilip-det-test",
        network="ilip_detonation",
    )


def calls(log: Path) -> list[str]:
    return [line for line in log.read_text().splitlines() if line]


class TestTheHappyPath:
    async def test_a_container_that_exits_is_waited_for_and_removed(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("EXIT_CODE", "0")
        runner = DockerCliRunner(docker_binary=str(fake_docker))
        outcome = await runner.run(spec_for(tmp_path), timeout_seconds=5)

        assert outcome.timed_out is False
        assert outcome.exit_code == 0
        assert outcome.succeeded is True
        assert outcome.runtime_name == "runc"
        commands = [line.split()[0] for line in calls(call_log)]
        assert "run" in commands
        assert "wait" in commands
        assert "rm" in commands
        assert "kill" not in commands

    async def test_a_nonzero_exit_is_reported_not_swallowed(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("EXIT_CODE", "3")
        runner = DockerCliRunner(docker_binary=str(fake_docker))
        outcome = await runner.run(spec_for(tmp_path), timeout_seconds=5)
        assert outcome.exit_code == 3
        assert outcome.succeeded is False


class TestTheClockIsHeldOutside:
    async def test_a_container_that_never_exits_is_killed(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The whole requirement in one test: `docker wait` never returns, and
        the run still ends — because the clock belongs to the supervisor."""
        monkeypatch.setenv("HANG", "1")
        runner = DockerCliRunner(docker_binary=str(fake_docker))

        outcome = await runner.run(spec_for(tmp_path), timeout_seconds=0.5)

        assert outcome.timed_out is True
        assert outcome.succeeded is False

    async def test_the_kill_is_sigkill_not_a_polite_request(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """SIGTERM asks a hostile component to cooperate in its own termination.
        The case this control exists for is a page that will not yield."""
        monkeypatch.setenv("HANG", "1")
        runner = DockerCliRunner(docker_binary=str(fake_docker))
        await runner.run(spec_for(tmp_path), timeout_seconds=0.5)

        kills = [line for line in calls(call_log) if line.startswith("kill")]
        assert kills, "the container was never killed"
        assert "--signal KILL" in kills[0]

    async def test_the_container_is_removed_even_after_a_timeout(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`docker run --rm` is not used precisely so teardown does not depend on
        the daemon having observed a clean exit."""
        monkeypatch.setenv("HANG", "1")
        runner = DockerCliRunner(docker_binary=str(fake_docker))
        await runner.run(spec_for(tmp_path), timeout_seconds=0.5)

        removes = [line for line in calls(call_log) if line.startswith("rm")]
        assert removes, "the container was never removed"
        assert "--force" in removes[0]

    async def test_the_kill_happens_before_the_remove(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("HANG", "1")
        runner = DockerCliRunner(docker_binary=str(fake_docker))
        await runner.run(spec_for(tmp_path), timeout_seconds=0.5)

        commands = [line.split()[0] for line in calls(call_log)]
        assert commands.index("kill") < commands.index("rm")

    async def test_the_timeout_is_actually_bounded_by_the_deadline(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A timeout that fires eventually is not a timeout. The fake hangs for
        300 seconds; if the deadline were not enforced this test would hang with
        it."""
        import time

        monkeypatch.setenv("HANG", "1")
        runner = DockerCliRunner(docker_binary=str(fake_docker))
        started = time.monotonic()
        await runner.run(spec_for(tmp_path), timeout_seconds=0.5)
        elapsed = time.monotonic() - started
        assert elapsed < 30, f"the deadline was not enforced: {elapsed:.1f}s"


class TestTheDaemonsRuntimeIsRead:
    async def test_the_runtime_comes_from_inspect(
        self, fake_docker: Path, call_log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """SR-DET-13 asks what the run actually got, which is a question for the
        daemon rather than for the configuration."""
        monkeypatch.setenv("INSPECT_VALUE", "runsc")
        runner = DockerCliRunner(docker_binary=str(fake_docker))
        outcome = await runner.run(spec_for(tmp_path), timeout_seconds=5)
        assert outcome.runtime_name == "runsc"


class TestAFailedLaunchIsLoud:
    async def test_a_docker_run_that_fails_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A supervisor that treats "could not start" as "job produced nothing"
        would report a clean failure for a broken deployment."""
        script = tmp_path / "failing-docker"
        script.write_text("#!/bin/sh\necho 'no such image' >&2\nexit 125\n")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        runner = DockerCliRunner(docker_binary=str(script))
        with pytest.raises(RuntimeError, match="could not start"):
            await runner.run(spec_for(tmp_path), timeout_seconds=5)


class TestTheFakeIsHonest:
    """If the fake stops being executable the suite above passes vacuously."""

    def test_the_fake_docker_is_executable(self, fake_docker: Path) -> None:
        assert os.access(fake_docker, os.X_OK)
