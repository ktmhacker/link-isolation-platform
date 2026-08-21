"""Per-job directories: created, handed over, read back, destroyed.

One directory per detonation, never reused (SR-DET-12). Reuse is the whole
attack: a profile, a cookie jar, or a leftover download from the previous run is
state that crosses from one submission to the next, and cross-submission state
in the detonation zone means one hostile page can observe — or plant evidence
for — another tenant's analysis.

**Why the host path and the supervisor's path are two different strings.**

In Stage 1 the supervisor runs in a container and talks to the Docker daemon on
the host. ``--mount source=`` is interpreted by the *daemon*, so it must be a
path in the host's filesystem, while the supervisor's own reads and writes go
through its own mount namespace. The same directory therefore has two names and
the code has to keep both straight. :class:`JobPaths` holds them side by side so
the distinction is visible at every call site rather than being a bug that only
appears when the supervisor is containerised — which is to say, only in
production.

Teardown removes the tree unconditionally, including after a failure. A job
directory that survives its job is evidence sitting on disk with no retention
policy attached to it, and the result bytes have already been copied into the
artifact store by then.
"""

from __future__ import annotations

import os
import shutil
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ilip.core.logging import get_logger
from ilip.detonation.contract import JobDescriptor, encode_job_descriptor

__all__ = [
    "JOB_FILENAME",
    "JobPaths",
    "create_job_dir",
    "destroy_job_dir",
    "write_job_descriptor",
]

_log = get_logger(__name__)

#: The descriptor's name inside the read-only mount.
JOB_FILENAME: Final[str] = "job.json"

#: The sandbox runs as this uid/gid (see
#: :attr:`ilip.supervisor.runner.SandboxSpec.user`). The out directory has to be
#: writable by it, and a bind mount carries the host's ownership through
#: unchanged — so the ownership is set here rather than hoped for.
SANDBOX_UID: Final[int] = 10001
SANDBOX_GID: Final[int] = 10001


@dataclass(frozen=True, slots=True)
class JobPaths:
    """The two views of one job's directories."""

    #: What this process opens.
    local_root: Path
    #: What the Docker daemon is told. Equal to ``local_root`` when the
    #: supervisor runs on the host rather than in a container.
    host_root: Path
    job_id: str

    @property
    def local_in(self) -> Path:
        return self.local_root / "in"

    @property
    def local_out(self) -> Path:
        return self.local_root / "out"

    @property
    def host_in(self) -> Path:
        return self.host_root / "in"

    @property
    def host_out(self) -> Path:
        return self.host_root / "out"


def create_job_dir(
    root: Path, *, host_root: Path | None = None, job_id: str | None = None
) -> JobPaths:
    """Make ``<root>/<job_id>/{in,out}`` for exactly one detonation.

    The job id is a UUIDv4 rather than the submission id. Two reasons, and the
    second is the one that matters: a directory named after the submission would
    put a control-plane identifier into a path the sandbox can read, and
    ``mkdir`` would fail on a retry of the same submission — turning a transient
    failure into a permanent one.
    """
    identifier = job_id or str(uuid.uuid4())
    paths = JobPaths(
        local_root=root / identifier,
        host_root=(host_root or root) / identifier,
        job_id=identifier,
    )
    paths.local_root.mkdir(parents=True, exist_ok=False)
    paths.local_in.mkdir(exist_ok=False)
    paths.local_out.mkdir(exist_ok=False)
    # `chmod` after `mkdir`, not `mkdir(mode=...)`. The mode argument is masked
    # by the process umask, so under a umask of 0077 a directory asked to be
    # 0o755 is created 0o700 — and the sandbox, running as uid 10001, cannot
    # traverse it to read its own job file. The failure is a `PermissionError`
    # inside the container on a path that looks perfectly correct from outside,
    # and it appears or not depending on the umask of whoever started the
    # supervisor. `chmod` is not masked.
    #
    # 0o700 on the root: only this process traverses it. The daemon resolves the
    # bind-mount sources as root, so it is unaffected.
    paths.local_root.chmod(0o700)
    # The sandbox must traverse `in` and read the descriptor inside it.
    paths.local_in.chmod(0o755)
    paths.local_out.chmod(0o770)
    _grant_to_sandbox(paths.local_out)
    return paths


def _grant_to_sandbox(path: Path) -> None:
    """Make the out directory writable by the sandbox uid.

    ``chown`` needs privilege the supervisor may not have. When it fails the
    fallback widens the mode instead — which is weaker, and is logged as such
    rather than passing silently. The directory is per-job and inside a root
    that is 0o700, so the widened mode is reachable only by something that has
    already traversed a directory it does not own.
    """
    try:
        os.chown(path, SANDBOX_UID, SANDBOX_GID)
    except (PermissionError, OSError) as exc:
        # Deliberate and logged. See the docstring: the parent is 0o700, so
        # this is reachable only through a directory nothing else can traverse,
        # and the alternative is a sandbox that cannot write its result at all.
        path.chmod(0o777)
        _log.info(
            "job_out_dir_chown_unavailable",
            reason=type(exc).__name__,
            fallback_mode="0o777",
            path=str(path),
        )


def write_job_descriptor(paths: JobPaths, descriptor: JobDescriptor) -> Path:
    """Write ``job.json`` into the read-only-to-the-sandbox input directory.

    Written 0o444. The mount is already ``readonly`` so this is redundant at the
    kernel level — and worth having anyway, because the two controls fail
    independently and a mount flag is one Compose edit from being dropped.
    """
    target = paths.local_in / JOB_FILENAME
    payload = encode_job_descriptor(descriptor)
    target.write_bytes(payload)
    target.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    return target


def destroy_job_dir(paths: JobPaths) -> None:
    """Remove the whole tree. Called in a ``finally``, never conditionally.

    ``shutil.rmtree`` follows no symlinks when removing (it uses ``lstat`` and
    unlinks links rather than their targets), so a sandbox that filled its out
    directory with links to ``/etc`` gets the links removed and nothing else.
    """
    try:
        shutil.rmtree(paths.local_root, ignore_errors=False)
    except FileNotFoundError:
        return
    except OSError as exc:
        # Never fatal: the detonation has already happened and its evidence is
        # already collected. A directory that could not be removed is an
        # operational problem, not a reason to fail the submission.
        _log.warning(
            "job_dir_teardown_failed",
            job_id=paths.job_id,
            error_type=type(exc).__name__,
        )
