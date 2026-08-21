"""Reading the result directory back out of the sandbox — SR-SUP-04…08, SR-DET-15.

The sandbox writes into a directory the supervisor created; the supervisor then
reads it. Between those two sentences is every filesystem attack there is, and
the mitigations are not "check the path before opening it" — that is a
time-of-check/time-of-use race with extra steps, and the attacker owns the
filesystem between the check and the use.

**What this module actually does instead**

The job root is opened *once* as a directory file descriptor, and every
subsequent read is an ``openat(dirfd, name, O_NOFOLLOW)`` relative to it. Three
properties follow, none of which depend on getting a string comparison right:

- ``name`` is a single path component (SR-SUP-04's charset admits no ``/``), so
  there is no path for ``..`` to traverse *through*. ``..`` itself is refused by
  name in the schema.
- ``O_NOFOLLOW`` makes the kernel refuse a symlink at the final component,
  atomically, with ``ELOOP``. Not "we checked and it was not a symlink" — the
  open itself fails, so swapping a file for a symlink after the check gains
  nothing.
- Resolution is relative to a *descriptor*, not a path, so replacing the job
  directory itself with a symlink after the fd is opened does not move the
  target. The fd keeps pointing at the inode it was opened on.

This is why the supervisor never calls :func:`os.path.realpath` on anything
derived from result content. Realpath answers a question about a moment that has
already passed. :func:`_open_regular_file` answers the question at the instant
it matters.

**Caps are enforced before reading** (SR-SUP-06). The directory is walked with
``lstat`` — which does not follow symlinks and does not open anything — and the
file count, per-file size, and total bytes are decided from that walk. Only then
is a byte read. A result directory of 10⁶ files is refused having opened none of
them; the alternative, discovering the total after reading it, is the denial of
service the cap exists to prevent.

**Artifact keys are ours** (SR-SUP-07). The result names a *file*; the object key
under which its bytes are stored is a UUIDv4 minted here. A result cannot choose
where its bytes land in the artifact store, so it cannot collide with, overwrite,
or guess another submission's object.

**Downloads are never executed** (SR-DET-15). Nothing here executes anything,
and nothing here can: files are opened read-only, their bytes are returned as
opaque :class:`bytes`, and the recorded content type is derived from the *kind*
the schema validated rather than from a sniffed magic number or a name suffix.
A captured ``.exe`` is stored as ``application/octet-stream`` with a SHA-256
computed over what was actually read.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat as stat_module
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ilip.core.logging import get_logger
from ilip.detonation.caps import CapsProfile
from ilip.detonation.contract import (
    ARTIFACT_NAME_PATTERN,
    MAX_RESULT_JSON_BYTES,
    ResultRejected,
    ResultRejection,
    ValidatedResult,
)

__all__ = [
    "RESULT_FILENAME",
    "CollectedArtifact",
    "CollectedResult",
    "DirectoryBudget",
    "collect_artifacts",
    "read_result_json",
    "survey_directory",
]

_log = get_logger(__name__)

#: The one file the supervisor looks for by name. Everything else it reads is
#: named by a validated claim inside this file.
RESULT_FILENAME: Final[str] = "result.json"

#: Read in chunks so a file that grew between the survey and the read cannot be
#: pulled into memory whole before the size check trips.
_CHUNK_BYTES: Final[int] = 256 * 1024

#: Content types by artifact kind. Chosen here, never taken from the result, and
#: never sniffed. ``application/octet-stream`` for a download is the point of
#: SR-DET-15: a captured ``.exe`` is opaque bytes, not an executable and not
#: something a browser should be encouraged to interpret.
_CONTENT_TYPES: Final[dict[str, str]] = {
    "screenshot": "image/png",
    "dom": "text/plain; charset=utf-8",
    "network_log": "application/json",
    "download": "application/octet-stream",
}


@dataclass(frozen=True, slots=True)
class DirectoryBudget:
    """What a result directory is allowed to be, before anything is opened."""

    max_files: int
    max_total_bytes: int
    max_file_bytes: int

    @classmethod
    def for_caps(cls, caps: CapsProfile) -> DirectoryBudget:
        """Derived from the caps the job ran under, not from a constant.

        The sandbox and the collector have to agree or every job fails at
        collection — see :meth:`ilip.detonation.caps.CapsProfile.result_bytes_ceiling`.
        """
        return cls(
            max_files=caps.max_screenshots + 16,
            max_total_bytes=caps.result_bytes_ceiling(),
            max_file_bytes=caps.max_response_bytes,
        )


@dataclass(frozen=True, slots=True)
class CollectedArtifact:
    """An artifact whose bytes the supervisor has actually seen."""

    #: Minted here (SR-SUP-07). Never from the result.
    object_key: str
    #: The name the sandbox used, kept for the evidence bundle so an analyst can
    #: correlate. Validated, and never used to open anything again.
    declared_name: str
    kind: str
    content_type: str
    size_bytes: int
    #: Computed over the bytes read, not copied from the claim.
    sha256: str
    #: Whether the claim matched what was on disk. Recorded rather than fatal:
    #: a mismatch is evidence about the sandbox, and discarding the artifact
    #: would discard the evidence of the lie along with it.
    digest_matched_claim: bool
    data: bytes


@dataclass(frozen=True, slots=True)
class CollectedResult:
    """The validated result plus the artifacts that were really there."""

    result: ValidatedResult
    artifacts: tuple[CollectedArtifact, ...]
    #: Claims that named a file which was absent, unreadable, a symlink, or not
    #: a regular file. Not fatal, always recorded.
    missing_claims: tuple[str, ...]


def survey_directory(root: Path, budget: DirectoryBudget) -> tuple[int, int]:
    """Count files and bytes without opening or following anything — SR-SUP-06.

    Returns ``(file_count, total_bytes)``. Raises :class:`ResultRejected` as soon
    as a budget is exceeded, which for the 10⁶-file case means the walk stops
    early rather than enumerating the lot to produce a number nobody needs.
    """
    files = 0
    total = 0
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            raise ResultRejected(
                ResultRejection.wrong_type, f"unreadable directory: {exc.strerror}"
            ) from None
        for entry in entries:
            # `follow_symlinks=False` throughout: a symlink is counted as the
            # link it is, never as the thing it points at. Following one here
            # would let a link to /dev/zero report an infinite size, or a link
            # to a directory outside the root pull the whole filesystem into
            # the walk.
            if entry.is_dir(follow_symlinks=False):
                stack.append(Path(entry.path))
                continue
            files += 1
            if files > budget.max_files:
                raise ResultRejected(
                    ResultRejection.too_many_items, f"more than {budget.max_files} files"
                )
            if entry.is_symlink():
                # Counted, not read. The claim that names it will be refused at
                # open time; this keeps a forest of symlinks from being free.
                continue
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError as exc:
                # A file that vanished between scandir and stat. Not counted
                # toward the byte budget because there are no bytes to count,
                # and logged because a result directory mutating under the
                # survey means the sandbox is still running.
                _log.info(
                    "result_entry_vanished",
                    name=entry.name,
                    error_type=type(exc).__name__,
                )
                continue
            if size > budget.max_file_bytes:
                raise ResultRejected(ResultRejection.too_large, f"{entry.name} is {size} bytes")
            total += size
            if total > budget.max_total_bytes:
                raise ResultRejected(
                    ResultRejection.too_large,
                    f"directory exceeds {budget.max_total_bytes} bytes",
                )
    return files, total


def read_result_json(root: Path) -> bytes:
    """Read ``result.json`` from the job root, refusing a symlink.

    Its own size cap is :data:`MAX_RESULT_JSON_BYTES` rather than the artifact
    cap: this file is parsed, and a parsed file is a memory cost that an opaque
    blob is not.
    """
    dir_fd = _open_directory(root)
    try:
        data = _read_regular_file(dir_fd, RESULT_FILENAME, max_bytes=MAX_RESULT_JSON_BYTES)
    except FileNotFoundError:
        raise ResultRejected(ResultRejection.missing_field, RESULT_FILENAME) from None
    finally:
        os.close(dir_fd)
    return data


def collect_artifacts(
    root: Path, result: ValidatedResult, budget: DirectoryBudget
) -> CollectedResult:
    """Read the files the result claims, under the job root, following nothing."""
    dir_fd = _open_directory(root)
    collected: list[CollectedArtifact] = []
    missing: list[str] = []
    try:
        for claim in result.artifacts:
            # Re-checked at the point of use even though the schema already
            # validated it. This function is public and the cost is a regex.
            if not ARTIFACT_NAME_PATTERN.match(claim.name) or claim.name in {".", ".."}:
                raise ResultRejected(ResultRejection.bad_artifact_name, claim.name)
            try:
                data = _read_regular_file(dir_fd, claim.name, max_bytes=budget.max_file_bytes)
            except (FileNotFoundError, IsADirectoryError):
                missing.append(claim.name)
                continue
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EMLINK):
                    # O_NOFOLLOW refused a symlink. This is an escape attempt,
                    # not a missing file, and it is logged as one.
                    _log.warning(
                        "supervisor_artifact_symlink_refused",
                        artifact=claim.name,
                        reason=ResultRejection.bad_artifact_name.value,
                    )
                    missing.append(claim.name)
                    continue
                raise
            digest = hashlib.sha256(data).hexdigest()
            collected.append(
                CollectedArtifact(
                    object_key=_mint_object_key(),
                    declared_name=claim.name,
                    kind=claim.kind,
                    content_type=_CONTENT_TYPES[claim.kind],
                    size_bytes=len(data),
                    sha256=digest,
                    digest_matched_claim=(digest == claim.sha256),
                    data=data,
                )
            )
    finally:
        os.close(dir_fd)
    return CollectedResult(
        result=result, artifacts=tuple(collected), missing_claims=tuple(missing)
    )


def _mint_object_key() -> str:
    """SR-SUP-07. UUIDv4, generated supervisor-side, never from result content."""
    return str(uuid.uuid4())


def _open_directory(root: Path) -> int:
    """A descriptor for the job root, refusing a symlinked root itself."""
    return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def _read_regular_file(dir_fd: int, name: str, *, max_bytes: int) -> bytes:
    """``openat`` relative to the job root, refusing symlinks and specials.

    ``O_NOFOLLOW`` handles the symlink. The ``S_ISREG`` check on the *opened
    descriptor* handles the rest: a FIFO would block the supervisor forever on
    read, and a device node would read something that is not a file at all.
    Checking the fd rather than the path means the answer describes the thing
    that was opened, not the thing that was named.
    """
    # O_NONBLOCK is load-bearing, not tidiness. Opening a FIFO read-only
    # *blocks until a writer appears*, so without it a named pipe in the out
    # directory hangs the supervisor here — before the S_ISREG check below ever
    # runs, and for as long as the sandbox cares to leave it there. With it the
    # open returns immediately and the check does its job. On a regular file the
    # flag has no effect.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    flags |= getattr(os, "O_NOCTTY", 0)
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat_module.S_ISREG(info.st_mode):
            raise IsADirectoryError(errno.EISDIR, "not a regular file", name)
        if info.st_size > max_bytes:
            raise ResultRejected(ResultRejection.too_large, f"{name} is {info.st_size} bytes")
        chunks: list[bytes] = []
        read = 0
        while True:
            chunk = os.read(fd, _CHUNK_BYTES)
            if not chunk:
                break
            read += len(chunk)
            if read > max_bytes:
                # The file grew between fstat and read. Refuse rather than
                # truncate: a file that changes size while being collected is
                # a sandbox still running when it should not be.
                raise ResultRejected(ResultRejection.too_large, name)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)
