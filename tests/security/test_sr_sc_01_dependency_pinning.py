"""SR-SC-01 — every dependency pinned to an exact version, with hashes.

M1 done-when: *CI must block an unpinned dependency.* Asserting that the real
lockfiles are clean proves only that they are clean today. The control itself is
proved by the negative cases: a gate that never fires is not a gate.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.check_pinned import check_file

pytestmark = pytest.mark.security


class TestRealLockfiles:
    @pytest.mark.parametrize("name", ["base.txt", "dev.txt"])
    def test_committed_requirements_are_fully_pinned(self, repo_root: Path, name: str) -> None:
        problems = check_file(repo_root / "requirements" / name)
        assert not problems, "\n".join(str(p) for p in problems)

    def test_lockfiles_actually_contain_requirements(self, repo_root: Path) -> None:
        """Guard against the gate passing because the file is empty."""
        content = (repo_root / "requirements" / "base.txt").read_text(encoding="utf-8")
        assert content.count("--hash=sha256:") > 10
        assert "fastapi==" in content


class TestGateFiresOnUnpinnedDependencies:
    """Each case is a way a dependency can become attacker-substitutable."""

    def _write(self, tmp_path: Path, content: str) -> Path:
        path = tmp_path / "requirements.txt"
        path.write_text(content, encoding="utf-8")
        return path

    def test_bare_package_name_is_rejected(self, tmp_path: Path) -> None:
        problems = check_file(self._write(tmp_path, "requests\n"))
        assert problems
        assert "not pinned to an exact version" in problems[0].reason

    def test_version_range_is_rejected(self, tmp_path: Path) -> None:
        problems = check_file(self._write(tmp_path, "requests>=2.0\n"))
        assert problems
        assert "not pinned to an exact version" in problems[0].reason

    def test_exact_version_without_hashes_is_rejected(self, tmp_path: Path) -> None:
        """The subtle one: pinned, looks responsible, still substitutable by a
        compromised index because nothing verifies the artefact."""
        problems = check_file(self._write(tmp_path, "requests==2.32.3\n"))
        assert problems
        assert "no --hash=sha256 entry" in problems[0].reason

    def test_editable_install_is_rejected(self, tmp_path: Path) -> None:
        problems = check_file(self._write(tmp_path, "-e ./local-package\n"))
        assert problems
        assert "editable" in problems[0].reason

    def test_direct_url_requirement_is_rejected(self, tmp_path: Path) -> None:
        problems = check_file(
            self._write(tmp_path, "requests @ https://example.invalid/requests.whl\n")
        )
        assert problems

    def test_vcs_requirement_is_rejected(self, tmp_path: Path) -> None:
        problems = check_file(
            self._write(tmp_path, "git+https://example.invalid/pkg.git#egg=pkg\n")
        )
        assert problems
        assert "URL/VCS" in problems[0].reason

    def test_index_redirection_is_rejected(self, tmp_path: Path) -> None:
        """An --index-url smuggled into a lockfile redirects the entire build to
        a hostile mirror while every pin still looks correct."""
        problems = check_file(
            self._write(
                tmp_path,
                "--index-url https://mirror.invalid/simple\n"
                "requests==2.32.3 \\\n    --hash=sha256:" + "a" * 64 + "\n",
            )
        )
        assert problems
        assert "disallowed pip option" in problems[0].reason

    def test_a_correctly_pinned_file_passes(self, tmp_path: Path) -> None:
        """The positive control: the gate must not reject everything."""
        problems = check_file(
            self._write(
                tmp_path,
                "requests==2.32.3 \\\n"
                "    --hash=sha256:" + "a" * 64 + " \\\n"
                "    --hash=sha256:" + "b" * 64 + "\n"
                "    # via -r requirements/base.in\n",
            )
        )
        assert not problems, "\n".join(str(p) for p in problems)

    def test_missing_file_is_reported_rather_than_ignored(self, tmp_path: Path) -> None:
        problems = check_file(tmp_path / "absent.txt")
        assert problems
        assert "does not exist" in problems[0].reason
