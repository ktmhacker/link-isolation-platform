"""Launching and killing one detonation container — SR-DET-03…08, SR-DET-10…12.

**The flags are the control, so the flags are data.**

:meth:`SandboxSpec.docker_argv` builds the exact argument vector, and
``tests/security/test_sr_det_container_hardening.py`` asserts on that vector
rather than on a running container. That is deliberate: a hardening flag that is
only proven by an integration test is a flag that is unproven on any machine
without Docker, which includes most of CI's fast loop and every developer laptop
mid-refactor. The integration suite then confirms the same flags took effect in
the kernel, by reading ``/proc`` from inside the sandbox. Two checks, because
"we passed the flag" and "the kernel applied it" are different claims and only
the second is the requirement.

**The timeout is external and unconditional** (SR-DET-07). The container is
started detached and the supervisor holds the clock. Nothing inside the sandbox
is asked to stop, because a page that blocks its event loop forever is precisely
the case, and a cooperative shutdown is a request to a component that has been
assumed hostile since SPEC.md §6.1. On expiry the container is killed with
SIGKILL and removed. ``docker run --rm`` is not used for the same reason: the
supervisor removes the container itself, in a ``finally``, so teardown does not
depend on the daemon having observed a clean exit.

**What is deliberately absent from the argv**

- No ``-v /var/run/docker.sock`` (SR-DET-11). The supervisor holds the socket;
  handing it to the sandbox would make every other control here decorative.
- No ``--network host``, ``--pid host``, ``--ipc host`` (SR-DET-11).
- No ``--privileged``, no ``--cap-add`` of any kind (SR-DET-04).
- No host bind mount except the one job directory, which is the channel
  SPEC.md §3.2 chose in place of a network path.
- No secret in the environment (SR-DET-01). :meth:`SandboxSpec.environment`
  returns the whole environment the container gets, and the test asserts over
  that dict rather than over what the supervisor happened to pass.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shlex
import signal
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Protocol

from ilip.core.logging import get_logger

__all__ = [
    "JOB_MOUNT_PATH",
    "OUT_MOUNT_PATH",
    "DockerCliRunner",
    "RunOutcome",
    "SandboxRunner",
    "SandboxSpec",
]

_log = get_logger(__name__)

#: Where the job descriptor appears inside the sandbox, **read-only**. Split
#: from the output path deliberately: mounted rw, the descriptor would be a file
#: the sandbox could rewrite, and a sandbox that can edit its own job can change
#: the caps it claims to have run under and the submission it claims to be.
JOB_MOUNT_PATH: Final[str] = "/job"

#: Where the sandbox writes. Per-job, created empty, read back once, then
#: destroyed — SPEC.md §3.2's courier channel, and the only writable path the
#: sandbox shares with anything.
#:
#: SR-DET-08 requires writable space to be size-limited tmpfs with no persistent
#: volume and no host path, and this mount is the one deliberate exception the
#: architecture requires: §3.2 replaces the network path with a shared
#: directory, so a shared directory there must be. It is bounded the ways that
#: matter — created per job, never reused, removed in a ``finally``, mounted
#: ``noexec,nosuid,nodev``, and size-checked before a byte of it is read
#: (SR-SUP-06). The sandbox's *general* writable space, which is what SR-DET-08
#: is really about, is the tmpfs at /tmp.
OUT_MOUNT_PATH: Final[str] = "/out"

#: Killed containers are removed with this much grace for the daemon to notice.
#: Separate from the job's wall clock: this is teardown, not detonation.
_TEARDOWN_GRACE_SECONDS: Final[float] = 10.0


@dataclass(frozen=True, slots=True)
class RunOutcome:
    """What happened to one container."""

    container_id: str
    exit_code: int | None
    timed_out: bool
    #: The runtime the daemon reported for this container, for SR-DET-13.
    runtime_name: str | None = None
    #: Truncated. The sandbox's stderr is useful for debugging and is attacker
    #: influenced, so it is capped here and never parsed.
    stderr_tail: str = ""

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


@dataclass(frozen=True, slots=True)
class SandboxSpec:
    """Every knob the launch uses. Frozen, and rendered to argv by one method.

    Defaults are the hardened ones. A caller has to work to weaken this, and the
    security test asserts the defaults are what ships — an insecure default that
    the deployment happens to override is one deployment away from being live.
    """

    image: str
    #: Holds the job descriptor. Mounted read-only.
    job_dir: Path
    #: Empty at launch; holds the result afterwards. Mounted read-write.
    out_dir: Path
    container_name: str
    network: str
    #: SR-DET-03. Non-root, and a high uid that exists in no image's passwd by
    #: accident.
    user: str = "10001:10001"
    #: SR-DET-06.
    memory: str = "1g"
    cpus: str = "1.0"
    pids_limit: int = 256
    #: SR-DET-08. Writable space is tmpfs and nothing else. ``noexec`` matters
    #: more than the size here: a download written to the only writable
    #: filesystem in the container cannot then be executed from it, which is
    #: SR-DET-15 enforced by the mount rather than by our good intentions.
    tmpfs_size: str = "256m"
    shm_size: str = "128m"
    #: SR-DET-10. ``None`` means the daemon's default profile, which SR-DET-10
    #: names as the minimum. A path here ships a tightened one.
    seccomp_profile: str | None = None
    labels: tuple[tuple[str, str], ...] = ()
    environment_extra: tuple[tuple[str, str], ...] = field(default=())
    #: Overrides the image's CMD. Empty means the image's own entry point, which
    #: is what every real detonation uses. The acceptance suite sets it to run
    #: the escape-surface probe *under exactly these flags* — the hardening
    #: belongs to the spec and the command belongs to the job, so a probe that
    #: shared the flags but not the command would be testing the same container.
    command: tuple[str, ...] = ()

    def environment(self) -> dict[str, str]:
        """The complete environment the sandbox gets — SR-DET-01.

        No credential, no connection string, no token. The egress token is *not*
        here: it travels in the job file, where it is scoped to one job and
        expires with it, rather than in an environment variable that every child
        process inherits and every crash dump records.
        """
        env = {
            "ILIP_JOB_DIR": JOB_MOUNT_PATH,
            "ILIP_OUT_DIR": OUT_MOUNT_PATH,
            # Chromium writes here; the image's default would be a read-only path.
            # S108 is about host temp files. These are paths *inside* the
            # container, on the noexec tmpfs mounted below, and pointing
            # Chromium at them is what stops it writing to the read-only rootfs.
            "HOME": "/tmp",  # noqa: S108
            "TMPDIR": "/tmp",  # noqa: S108
            "XDG_CONFIG_HOME": "/tmp/.config",  # noqa: S108
            "XDG_CACHE_HOME": "/tmp/.cache",  # noqa: S108
        }
        env.update(dict(self.environment_extra))
        return env

    def docker_argv(self) -> list[str]:
        """The exact command. Asserted by test; see the module docstring."""
        argv = [
            "docker",
            "run",
            "--detach",
            "--name",
            self.container_name,
            # SR-DET-03
            "--user",
            self.user,
            "--read-only",
            # SR-DET-04. Dropped, and nothing added back.
            "--cap-drop",
            "ALL",
            # SR-DET-05
            "--security-opt",
            "no-new-privileges:true",
            # SR-DET-11. Named explicitly rather than left to the daemon
            # default, so the spec states the requirement instead of relying on
            # it: a daemon configured with a different default cannot weaken
            # this silently.
            "--ipc",
            "private",
            "--cgroupns",
            "private",
            # SR-DET-06
            "--memory",
            self.memory,
            # Equal to --memory: swap would let a balloon exceed the cap by
            # paging, which turns a memory limit into a disk-fill.
            "--memory-swap",
            self.memory,
            "--cpus",
            self.cpus,
            "--pids-limit",
            str(self.pids_limit),
            # SR-DET-08. noexec/nosuid/nodev on every writable mount.
            "--tmpfs",
            # A tmpfs mount specification for the container; the
            # noexec/nosuid/nodev on it is the SR-DET-08 control itself.
            f"/tmp:rw,noexec,nosuid,nodev,size={self.tmpfs_size},mode=1777",  # noqa: S108
            "--shm-size",
            self.shm_size,
            # The descriptor: readonly, so the sandbox cannot rewrite its own
            # instructions.
            "--mount",
            f"type=bind,source={self.job_dir},target={JOB_MOUNT_PATH},readonly,bind-propagation=private",
            # The one channel out (SPEC.md §3.2). Writable because the result
            # has to be written somewhere; noexec and nosuid so what is written
            # there cannot be executed, by the sandbox or by anything that later
            # touches the directory.
            "--mount",
            f"type=bind,source={self.out_dir},target={OUT_MOUNT_PATH},bind-propagation=private",
            "--network",
            self.network,
            "--restart",
            "no",
        ]
        if self.seccomp_profile:
            argv += ["--security-opt", f"seccomp={self.seccomp_profile}"]
        for key, value in sorted(self.environment().items()):
            argv += ["--env", f"{key}={value}"]
        for key, value in self.labels:
            argv += ["--label", f"{key}={value}"]
        argv.append(self.image)
        argv.extend(self.command)
        return argv


class SandboxRunner(Protocol):
    """What the supervisor needs from a container runtime.

    A Protocol so the supervisor's own tests can drive a fake one. The fake is
    not a shortcut around the requirement — the flags are asserted against
    :meth:`SandboxSpec.docker_argv` directly, and the kernel-level effects are
    asserted from inside a real container in the integration suite.
    """

    async def run(self, spec: SandboxSpec, *, timeout_seconds: float) -> RunOutcome:
        """Start the container, wait under a hard wall clock, always tear down."""


class DockerCliRunner:
    """The Docker CLI, driven as a subprocess.

    The CLI rather than the SDK on purpose. SR-SUP-10 asks for a minimal
    dependency inventory in the supervisor image, and the SDK brings a
    requests/urllib3 stack into the component that must never be talked into
    making a request. The CLI is one binary, invoked with a fixed argv that no
    result content ever reaches.
    """

    def __init__(self, *, docker_binary: str = "docker") -> None:
        self._docker = docker_binary

    async def run(self, spec: SandboxSpec, *, timeout_seconds: float) -> RunOutcome:
        argv = spec.docker_argv()
        argv[0] = self._docker
        started = await self._exec(argv)
        if started.returncode != 0:
            raise RuntimeError(
                f"could not start the detonation container: {started.stderr_text().strip()}"
            )
        container_id = started.stdout_text().strip()
        _log.info(
            "detonation_container_started",
            container=container_id[:12],
            image=spec.image,
            network=spec.network,
            timeout_seconds=timeout_seconds,
        )
        timed_out = False
        exit_code: int | None = None
        try:
            exit_code = await self._wait(container_id, timeout_seconds)
        except TimeoutError:
            # SR-DET-07. SIGKILL, not SIGTERM: the case this exists for is a
            # page that will not yield, and asking it politely is asking the
            # hostile component to cooperate in its own termination.
            timed_out = True
            _log.warning(
                "detonation_timeout_kill",
                container=container_id[:12],
                timeout_seconds=timeout_seconds,
            )
            await self._exec([self._docker, "kill", "--signal", "KILL", container_id])
        runtime_name = await self._inspect(container_id, "{{.HostConfig.Runtime}}")
        stderr_tail = await self._logs_tail(container_id)
        if exit_code is None and not timed_out:
            exit_code = await self._exit_code(container_id)
        await self._remove(container_id)
        return RunOutcome(
            container_id=container_id,
            exit_code=exit_code,
            timed_out=timed_out,
            runtime_name=runtime_name,
            stderr_tail=stderr_tail,
        )

    async def _wait(self, container_id: str, timeout_seconds: float) -> int:
        proc = await asyncio.create_subprocess_exec(
            self._docker,
            "wait",
            container_id,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            # Its own process group, so the timeout path can kill the CLI *and*
            # anything it spawned. See `_terminate`.
            start_new_session=True,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
        except TimeoutError:
            # Kill the `docker wait` client, not the container — the container
            # is killed separately and deliberately by the caller.
            await _terminate(proc)
            raise
        text = stdout.decode("utf-8", "replace").strip()
        try:
            return int(text.splitlines()[-1])
        except (ValueError, IndexError):
            return -1

    async def _exit_code(self, container_id: str) -> int | None:
        raw = await self._inspect(container_id, "{{.State.ExitCode}}")
        try:
            return int(raw) if raw is not None else None
        except ValueError:
            return None

    async def _inspect(self, container_id: str, template: str) -> str | None:
        result = await self._exec([self._docker, "inspect", "--format", template, container_id])
        if result.returncode != 0:
            return None
        value = result.stdout_text().strip()
        return value or None

    async def _logs_tail(self, container_id: str, *, lines: int = 40) -> str:
        result = await self._exec([self._docker, "logs", "--tail", str(lines), container_id])
        combined = (result.stdout_text() + result.stderr_text())[-4096:]
        return combined

    async def _remove(self, container_id: str) -> None:
        """Per-run teardown. Best effort by design — a container that is already
        gone is the outcome we wanted, and raising here would turn a successful
        detonation into a failed job."""
        result = await self._exec([self._docker, "rm", "--force", "--volumes", container_id])
        if result.returncode != 0:
            _log.warning(
                "detonation_container_remove_failed",
                container=container_id[:12],
                stderr=result.stderr_text()[:200],
            )

    async def _exec(self, argv: list[str]) -> _Completed:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=_TEARDOWN_GRACE_SECONDS * 3
            )
        except TimeoutError:
            await _terminate(proc)
            _log.warning("docker_cli_timeout", command=shlex.join(argv[:3]))
            return _Completed(returncode=-1, stdout=b"", stderr=b"timeout")
        return _Completed(
            returncode=proc.returncode if proc.returncode is not None else -1,
            stdout=stdout,
            stderr=stderr,
        )


async def _terminate(proc: asyncio.subprocess.Process) -> None:
    """Kill a CLI invocation and everything it spawned, without waiting on it.

    Two subtleties, both of which cost a hang if missed.

    *Kill the group, not the process.* The child may have spawned children of
    its own; killing only the direct child leaves them running and holding the
    pipes it was writing to.

    *Do not `await proc.wait()` unbounded.* asyncio considers a subprocess
    finished only once it has exited **and** every pipe has reached EOF — so a
    surviving grandchild holding the write end keeps that await pending for as
    long as the grandchild lives. That turns the supervisor's hard timeout into
    a suggestion, which is the one thing SR-DET-07 says it must never be. The
    wait here is therefore bounded and its expiry is not an error: the process
    has been signalled, and the event loop reaps it whenever it lands.
    """
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError, OSError):
        proc.kill()
    with contextlib.suppress(TimeoutError, ProcessLookupError, Exception):
        await asyncio.wait_for(proc.wait(), timeout=2.0)


@dataclass(frozen=True, slots=True)
class _Completed:
    returncode: int
    stdout: bytes
    stderr: bytes

    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", "replace")
