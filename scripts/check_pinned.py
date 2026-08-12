#!/usr/bin/env python3
"""Supply-chain gate: every dependency pinned to an exact version, with hashes.

Implements SR-SC-01. Run over the compiled requirements files:

    python scripts/check_pinned.py requirements/base.txt requirements/dev.txt

Exits non-zero, with a specific diagnostic per offending line, when it finds:

* a requirement that is not ``name==version`` (ranges, ``>=``, bare names);
* a requirement with no ``--hash=sha256:`` entry;
* an editable install (``-e``/``--editable``);
* a direct URL, VCS or local-path requirement, which cannot be hash-verified in
  a way that survives the remote being changed under us;
* an unexpected pip option, which is how an attacker-supplied ``--index-url``
  would redirect the whole build to a hostile mirror.

Deliberately dependency-free: this runs in CI *before* anything is installed, so
it cannot import a third-party parser.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

#: Options that are safe inside a compiled requirements file. Anything else --
#: notably --index-url, --extra-index-url, --find-links, --trusted-host -- is
#: rejected: those redirect resolution to a different source.
_ALLOWED_OPTIONS = frozenset({"--require-hashes", "--no-binary", "--only-binary"})

_REQUIREMENT = re.compile(
    r"""
    \A
    (?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)      # distribution name
    (?P<extras>\[[A-Za-z0-9,._-]+\])?         # optional extras
    ==
    (?P<version>[A-Za-z0-9][A-Za-z0-9.*+!_-]*)  # exact version
    \s*
    (?P<rest>.*)
    \Z
    """,
    re.VERBOSE | re.DOTALL,
)

_HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}")

_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")


class Problem:
    __slots__ = ("line_no", "path", "reason", "text")

    def __init__(self, path: Path, line_no: int, text: str, reason: str) -> None:
        self.path = path
        self.line_no = line_no
        self.text = text
        self.reason = reason

    def __str__(self) -> str:
        excerpt = self.text if len(self.text) <= 90 else self.text[:87] + "..."
        return f"{self.path}:{self.line_no}: {self.reason}\n    {excerpt}"


def _logical_lines(path: Path) -> list[tuple[int, str]]:
    """Join backslash continuations into one logical line each.

    ``pip-compile --generate-hashes`` emits one requirement spread over several
    physical lines; the hashes belong to the requirement above them.
    """
    logical: list[tuple[int, str]] = []
    buffer: list[str] = []
    start_line = 0

    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = line_no
        # Strip trailing comments only outside of continuations to keep it simple;
        # pip-compile never puts a comment mid-continuation.
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].strip())
            continue
        buffer.append(stripped)
        logical.append((start_line, " ".join(part for part in buffer if part)))
        buffer = []

    if buffer:
        logical.append((start_line, " ".join(buffer)))
    return logical


def check_file(path: Path) -> list[Problem]:
    if not path.is_file():
        return [Problem(path, 0, "", "requirements file does not exist")]

    problems: list[Problem] = []

    for line_no, line in _logical_lines(path):
        # Drop trailing "# via ..." annotations pip-compile appends.
        content = line.split(" #", 1)[0].strip()
        if not content:
            continue

        if content.startswith(("-e ", "--editable")):
            problems.append(
                Problem(path, line_no, content, "editable install is not hash-verifiable")
            )
            continue

        if content.startswith("-"):
            option = content.split("=", 1)[0].split(" ", 1)[0]
            if option not in _ALLOWED_OPTIONS:
                problems.append(
                    Problem(
                        path,
                        line_no,
                        content,
                        f"disallowed pip option {option!r} (can redirect the package source)",
                    )
                )
            continue

        if content.startswith(_VCS_PREFIXES) or "://" in content.split(" ", 1)[0]:
            problems.append(
                Problem(path, line_no, content, "direct URL/VCS requirement is not permitted")
            )
            continue

        match = _REQUIREMENT.match(content)
        if match is None:
            problems.append(
                Problem(
                    path,
                    line_no,
                    content,
                    "not pinned to an exact version (expected 'name==version')",
                )
            )
            continue

        if not _HASH.search(match.group("rest")):
            problems.append(
                Problem(
                    path,
                    line_no,
                    content,
                    f"{match.group('name')}=={match.group('version')} has no --hash=sha256 entry",
                )
            )

    return problems


def main(argv: list[str]) -> int:
    paths = [Path(arg) for arg in argv[1:]]
    if not paths:
        print("usage: check_pinned.py <requirements.txt> [...]", file=sys.stderr)
        return 2

    all_problems: list[Problem] = []
    for path in paths:
        all_problems.extend(check_file(path))

    if all_problems:
        print(f"SR-SC-01 FAILED: {len(all_problems)} unpinned/unsafe requirement(s)\n")
        for problem in all_problems:
            print(str(problem))
        print(
            "\nRegenerate with 'make deps' (pip-compile --generate-hashes). "
            "Never hand-edit a compiled requirements file."
        )
        return 1

    checked = ", ".join(str(p) for p in paths)
    print(f"SR-SC-01 OK: all requirements pinned with hashes ({checked})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
