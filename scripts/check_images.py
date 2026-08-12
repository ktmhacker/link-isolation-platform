#!/usr/bin/env python3
"""Container base-image pinning gate (SR-SC-02).

Scans Dockerfiles and Compose files for image references and rejects floating
ones. Two strictness levels:

* **default** — an image must carry an explicit, non-floating version tag.
  ``:latest``, ``:stable``, ``:main``, ``:edge`` and bare (untagged) references
  are rejected, because what they resolve to changes under you.
* **``--require-digest``** — an image must additionally be pinned by
  ``@sha256:``. This is the SR-SC-02 target state. It is opt-in today because
  resolving digests needs registry access; run ``make pin-images`` on a host
  with network access, then turn this on permanently in CI.

Dependency-free so it can run before anything is installed.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

_FLOATING_TAGS = frozenset({"latest", "stable", "main", "master", "edge", "dev", "nightly"})

# `FROM image[:tag][@digest] [AS stage]`, ignoring ARG-substituted stage refs.
_DOCKERFILE_FROM = re.compile(r"^\s*FROM\s+(?P<ref>\S+)", re.IGNORECASE | re.MULTILINE)
# `image: something` in a Compose file (quoted or bare).
_COMPOSE_IMAGE = re.compile(r"^\s*image:\s*[\"']?(?P<ref>[^\"'\s#]+)", re.MULTILINE)

_TARGETS = (
    ("deploy/images", "*.Dockerfile"),
    ("deploy/compose", "*.yml"),
)


class Finding:
    __slots__ = ("path", "reason", "ref")

    def __init__(self, path: Path, ref: str, reason: str) -> None:
        self.path = path
        self.ref = ref
        self.reason = reason

    def __str__(self) -> str:
        return f"{self.path}: {self.ref}\n    {self.reason}"


def _is_build_stage_reference(ref: str, text: str) -> bool:
    """True for `FROM builder`-style references to an earlier stage in the file."""
    return bool(re.search(rf"^\s*FROM\s+\S+\s+AS\s+{re.escape(ref)}\s*$", text, re.I | re.M))


def check_reference(ref: str, path: Path, require_digest: bool) -> Finding | None:
    if ref.startswith("$"):  # build-arg indirection; nothing to verify statically
        return None

    has_digest = "@sha256:" in ref
    name_and_tag = ref.split("@", 1)[0]
    # Strip a registry host with a port before looking for a tag separator.
    last_segment = name_and_tag.rsplit("/", 1)[-1]
    tag = last_segment.split(":", 1)[1] if ":" in last_segment else None

    if require_digest and not has_digest:
        return Finding(path, ref, "not pinned by digest (SR-SC-02); run 'make pin-images'")

    if has_digest:
        return None

    if tag is None:
        return Finding(path, ref, "no version tag: resolves to :latest implicitly")
    if tag.lower() in _FLOATING_TAGS:
        return Finding(path, ref, f"floating tag ':{tag}' — pin an exact version")
    return None


def scan(root: Path, require_digest: bool) -> list[Finding]:
    findings: list[Finding] = []
    for subdir, glob in _TARGETS:
        directory = root / subdir
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob(glob)):
            text = path.read_text(encoding="utf-8")
            pattern = _DOCKERFILE_FROM if path.suffix == ".Dockerfile" else _COMPOSE_IMAGE
            for match in pattern.finditer(text):
                ref = match.group("ref")
                if path.suffix == ".Dockerfile" and _is_build_stage_reference(ref, text):
                    continue
                finding = check_reference(ref, path.relative_to(root), require_digest)
                if finding is not None:
                    findings.append(finding)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument(
        "--require-digest",
        action="store_true",
        help="enforce @sha256 digest pinning (SR-SC-02 target state)",
    )
    args = parser.parse_args(argv)

    findings = scan(args.root, args.require_digest)
    if findings:
        level = "SR-SC-02" if args.require_digest else "image pinning"
        print(f"{level} FAILED: {len(findings)} unpinned image reference(s)\n")
        for finding in findings:
            print(str(finding))
        return 1

    mode = "digest-pinned" if args.require_digest else "version-tagged (digests pending)"
    print(f"image pinning OK: all base images are {mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
