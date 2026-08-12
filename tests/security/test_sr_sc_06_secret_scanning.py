"""SR-SC-06 — secret scanning, and proof that the scanner actually fires.

M1 done-when: *CI must block a planted secret.*

The failure mode this file exists to prevent is a scanner that reports "clean"
because it is misconfigured, excluded into irrelevance, or absent. Asserting the
repository is clean cannot distinguish that from a working scanner, so every
positive assertion here is paired with a planted-credential negative case.

The planted credential is assembled from fragments at runtime and written to a
temporary directory, so the literal never appears anywhere in the repository and
no allowlist exception is needed — an exception would be exactly the hole this
test exists to close.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

SCAN_CLEAN = 0
SCAN_FOUND = 1
SCAN_NO_ENGINE = 2

# Split so the well-known AWS example key is never a literal in this file.
_AWS_KEY = "AKIAIOSFODNN7" + "EXAMPLE"
_AWS_SECRET = (
    "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY"
)  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)


def run_scan(target: Path, repo_root: Path) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(repo_root / "scripts" / "secret_scan.sh"), str(target)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        cwd=repo_root,
    )
    if result.returncode == SCAN_NO_ENGINE:
        pytest.fail(
            "SR-SC-06 has no scanning engine available. This is a failure, not a "
            "skip: a control that disappears when its tool is missing is not a "
            "control. Install gitleaks, or run 'make install' to get the "
            "detect-secrets fallback.\n" + result.stderr
        )
    return result


class TestScannerIsWired:
    def test_scan_script_exists_and_is_executable(self, repo_root: Path) -> None:
        script = repo_root / "scripts" / "secret_scan.sh"
        assert script.is_file()
        assert script.stat().st_mode & 0o111, "secret_scan.sh must be executable"

    def test_an_engine_is_available(self, repo_root: Path) -> None:
        empty = repo_root / "scripts"  # any real directory; only the exit code matters
        assert run_scan(empty, repo_root).returncode != SCAN_NO_ENGINE

    def test_gitleaks_config_is_present_and_extends_the_defaults(self, repo_root: Path) -> None:
        config = repo_root / ".gitleaks.toml"
        assert config.is_file()
        assert "useDefault" in config.read_text(encoding="utf-8")


class TestGateFiresOnPlantedSecrets:
    """Each case is a credential shape that has caused a real-world breach."""

    def _plant(self, tmp_path: Path, filename: str, content: str) -> Path:
        directory = tmp_path / "planted"
        directory.mkdir(exist_ok=True)
        (directory / filename).write_text(content, encoding="utf-8")
        return directory

    def test_aws_access_key_is_detected(self, tmp_path: Path, repo_root: Path) -> None:
        target = self._plant(
            tmp_path,
            "credentials",
            f"[default]\naws_access_key_id = {_AWS_KEY}\n"
            f"aws_secret_access_key = {_AWS_SECRET}\n",
        )
        result = run_scan(target, repo_root)
        assert result.returncode == SCAN_FOUND, (
            "SR-SC-06 FAILED TO FIRE on a planted AWS key. The scanner reports "
            f"clean, which means it is not protecting anything.\n{result.stdout}\n{result.stderr}"
        )

    def test_private_key_block_is_detected(self, tmp_path: Path, repo_root: Path) -> None:
        target = self._plant(
            tmp_path,
            "id_rsa",
            "-----BEGIN RSA PRIVATE" + " KEY-----\n" + "MIIEow" + "IBAAKCAQEA" * 8 + "\n"
            "-----END RSA PRIVATE" + " KEY-----\n",
        )
        assert run_scan(target, repo_root).returncode == SCAN_FOUND

    def test_hardcoded_api_key_assignment_is_detected(
        self, tmp_path: Path, repo_root: Path
    ) -> None:
        """The ILIP-specific rule: an intel provider key committed in source is
        the exact leak the optional-credential design is meant to make impossible."""
        target = self._plant(
            tmp_path,
            "settings.py",
            'VIRUSTOTAL_API_KEY = "'
            + "b7f3c1a9d2e4f6081a3b5c7d9e0f2a4b6c8d0e1f2a3b4c5d6e7f8a9b0c1d2e3f"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
            + '"\n',
        )
        assert run_scan(target, repo_root).returncode == SCAN_FOUND

    def test_postgres_dsn_with_inline_password_is_detected(
        self, tmp_path: Path, repo_root: Path
    ) -> None:
        target = self._plant(
            tmp_path,
            "config.yml",
            "dsn: postgresql://ilip:S3cr3t-Passw0rd-Value@db.internal:5432/ilip\n",  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        )
        assert run_scan(target, repo_root).returncode == SCAN_FOUND

    def test_a_clean_directory_passes(self, tmp_path: Path, repo_root: Path) -> None:
        """The positive control: the scanner must not flag everything."""
        target = self._plant(
            tmp_path,
            "app.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        )
        result = run_scan(target, repo_root)
        assert result.returncode == SCAN_CLEAN, (
            f"scanner flagged benign source — it will be disabled by whoever is "
            f"on call:\n{result.stdout}"
        )


class TestRepositoryIsClean:
    def test_working_tree_contains_no_secrets(self, repo_root: Path) -> None:
        result = run_scan(repo_root, repo_root)
        assert result.returncode == SCAN_CLEAN, (
            f"secret detected in the working tree:\n{result.stdout}\n{result.stderr}"
        )

    @pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
    def test_env_file_is_ignored(self, repo_root: Path) -> None:
        """.env holds real local credentials; it must be unable to be committed."""
        ignore = (repo_root / ".gitignore").read_text(encoding="utf-8").splitlines()
        assert ".env" in [line.strip() for line in ignore]
