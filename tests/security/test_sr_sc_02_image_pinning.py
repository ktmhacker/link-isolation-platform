"""SR-SC-02 — container base images carry no floating references.

Current state is honest and partial: images are pinned to exact version tags,
not to digests. Tags are mutable, so this is weaker than SR-SC-02's target
state; the gate for that (``--require-digest``) is written and tested here, and
is switched on once ``make pin-images`` can reach a registry. See the KNOWN GAP
note in ``deploy/images/api.Dockerfile``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.check_images import check_reference, scan

pytestmark = pytest.mark.security

DUMMY = Path("deploy/images/api.Dockerfile")
DIGEST = "@sha256:" + "0" * 64


class TestCommittedImages:
    def test_no_floating_tags_anywhere(self, repo_root: Path) -> None:
        findings = scan(repo_root, require_digest=False)
        assert not findings, "\n".join(str(f) for f in findings)

    def test_the_scan_actually_found_images(self, repo_root: Path) -> None:
        """Guard against the gate passing because it matched nothing."""
        dockerfile = (repo_root / "deploy" / "images" / "api.Dockerfile").read_text(
            encoding="utf-8"
        )
        assert "FROM python:3.12" in dockerfile

    @pytest.mark.xfail(
        reason=(
            "SR-SC-02 target state, not yet reached: digests need registry access "
            "to resolve. Run 'make pin-images', then delete this xfail and add "
            "--require-digest to the CI gate. Fabricating digests would be worse "
            "than the gap."
        ),
        strict=False,
    )
    def test_images_are_digest_pinned(self, repo_root: Path) -> None:
        findings = scan(repo_root, require_digest=True)
        assert not findings, "\n".join(str(f) for f in findings)


class TestGateFiresOnFloatingReferences:
    @pytest.mark.parametrize(
        "ref",
        [
            "python:latest",
            "postgres:LATEST",  # case must not be an escape hatch
            "redis:stable",
            "alpine:edge",
            "node:nightly",
            "ubuntu:main",
        ],
    )
    def test_floating_tag_is_rejected(self, ref: str) -> None:
        finding = check_reference(ref, DUMMY, require_digest=False)
        assert finding is not None
        assert "floating tag" in finding.reason

    def test_untagged_image_is_rejected(self, ref: str = "python") -> None:
        """No tag means :latest — the same problem, less visibly."""
        finding = check_reference(ref, DUMMY, require_digest=False)
        assert finding is not None
        assert "implicitly" in finding.reason

    def test_registry_port_is_not_mistaken_for_a_tag(self) -> None:
        """`registry.local:5000/python` is untagged, not tagged ':5000/python'."""
        finding = check_reference("registry.local:5000/python", DUMMY, require_digest=False)
        assert finding is not None
        assert "implicitly" in finding.reason

    def test_exact_version_tag_is_accepted(self) -> None:
        assert check_reference("python:3.12.7-slim-bookworm", DUMMY, False) is None

    def test_digest_is_accepted(self) -> None:
        assert check_reference("python:3.12.7" + DIGEST, DUMMY, False) is None


class TestDigestGate:
    def test_version_tag_alone_fails_the_digest_gate(self) -> None:
        finding = check_reference("python:3.12.7-slim-bookworm", DUMMY, require_digest=True)
        assert finding is not None
        assert "digest" in finding.reason

    def test_digest_passes_the_digest_gate(self) -> None:
        assert check_reference("python:3.12.7" + DIGEST, DUMMY, require_digest=True) is None

    def test_build_arg_indirection_is_not_flagged(self) -> None:
        """`FROM $BASE_IMAGE` cannot be checked statically; flagging it would
        train people to ignore the gate."""
        assert check_reference("$BASE_IMAGE", DUMMY, require_digest=True) is None
