"""The job directory's modes must not depend on the operator's umask.

The defect this pins: `Path.mkdir(mode=...)` applies the process umask to the
mode it is given. Under the umask this was first run with — `0007` — a directory
asked to be `0o755` is created `0o750`, "other" loses traverse, and the sandbox
running as uid 10001 cannot enter `/job` to read its own descriptor. It fails
with `PermissionError` on a path that is perfectly correct when inspected from
outside the container, and it appears or disappears with the umask of whoever
started the supervisor.

That is the shape of bug worth a test rather than a comment: it passed on the
machine it was written on for hours, and the thing that decides whether it fails
is not in the repository at all.

The tests set a hostile umask deliberately. Asserting the modes under the
*ambient* umask would reproduce the original mistake — the assertion would pass
for the same reason the code did.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from ilip.supervisor.jobdir import SANDBOX_UID, create_job_dir

pytestmark = pytest.mark.security

#: Strips group and other permissions entirely — the strictest ordinary setting,
#: and the one that turns every `mkdir(mode=...)` into `mkdir(mode=0o700)`.
HOSTILE_UMASK = 0o077


@pytest.fixture
def hostile_umask() -> Iterator[None]:
    previous = os.umask(HOSTILE_UMASK)
    try:
        yield
    finally:
        os.umask(previous)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.usefixtures("hostile_umask")
class TestTheModesSurviveAHostileUmask:
    def test_the_input_directory_is_traversable_by_the_sandbox(self, tmp_path: Path) -> None:
        """The one that broke. Without the execute bit for "other", uid 10001
        cannot enter `/job`, and the detonation fails before it starts."""
        paths = create_job_dir(tmp_path)
        assert mode_of(paths.local_in) & stat.S_IXOTH, (
            f"the sandbox cannot traverse its own job directory: {mode_of(paths.local_in):o}"
        )
        assert mode_of(paths.local_in) & stat.S_IROTH

    def test_the_descriptor_is_readable_by_the_sandbox(self, tmp_path: Path) -> None:
        from ilip.detonation.contract import JobDescriptor
        from ilip.supervisor.jobdir import write_job_descriptor

        paths = create_job_dir(tmp_path)
        target = write_job_descriptor(
            paths,
            JobDescriptor(submission_id="s", url="http://x/", trace_id="t", caps="standard"),
        )
        assert mode_of(target) & stat.S_IROTH, f"job.json is unreadable: {mode_of(target):o}"

    def test_the_descriptor_is_still_not_writable_by_anyone(self, tmp_path: Path) -> None:
        """Readable is not the same as writable. A sandbox that can rewrite its
        own job can change the caps it claims to have run under."""
        from ilip.detonation.contract import JobDescriptor
        from ilip.supervisor.jobdir import write_job_descriptor

        paths = create_job_dir(tmp_path)
        target = write_job_descriptor(
            paths,
            JobDescriptor(submission_id="s", url="http://x/", trace_id="t", caps="standard"),
        )
        assert mode_of(target) & 0o222 == 0

    def test_the_output_directory_is_writable_by_the_sandbox(self, tmp_path: Path) -> None:
        """Either owned by uid 10001, or world-writable as the documented
        fallback when `chown` is unavailable. One of the two must hold, or the
        sandbox cannot write a result at all."""
        paths = create_job_dir(tmp_path)
        owned = paths.local_out.stat().st_uid == SANDBOX_UID
        world_writable = bool(mode_of(paths.local_out) & stat.S_IWOTH)
        assert owned or world_writable, (
            f"out dir is neither owned by the sandbox nor world-writable: "
            f"{mode_of(paths.local_out):o} uid={paths.local_out.stat().st_uid}"
        )

    def test_the_root_stays_private(self, tmp_path: Path) -> None:
        """The permissive modes below it are reachable only through a directory
        nothing else can traverse."""
        paths = create_job_dir(tmp_path)
        assert mode_of(paths.local_root) == 0o700


class TestTheModesAreTheSameUnderAPermissiveUmask:
    """The modes are a property of the code, not of the environment — so they
    must not drift the other way either."""

    def test_a_permissive_umask_does_not_widen_the_root(self, tmp_path: Path) -> None:
        previous = os.umask(0o000)
        try:
            paths = create_job_dir(tmp_path)
        finally:
            os.umask(previous)
        assert mode_of(paths.local_root) == 0o700
        assert mode_of(paths.local_in) == 0o755
