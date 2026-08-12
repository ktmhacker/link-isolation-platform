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
import tempfile
from collections.abc import Iterator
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

    def test_github_pat_is_detected(self, tmp_path: Path, repo_root: Path) -> None:
        """Regression: a GitHub PAT was committed to this repository as a bare
        `TXT.txt` at the root (ae870ef) and reached origin/main. The token itself
        was revocable; the lesson is that a token pasted into a scratch file with
        no assignment syntax around it is still a token, and the gate must see it
        as one."""
        # Exactly 36 characters after the prefix, because that is what a real PAT
        # is and what gitleaks' `github-pat` rule requires. The first version of
        # this test used 38 and passed anyway -- detect-secrets scores on entropy
        # and did not care, so the wrong-length fixture sailed through while
        # gitleaks, the engine that actually guards the repository and runs in
        # CI, would have ignored it. A fixture that is not the shape of the real
        # thing tests nothing. See TestEnginesAgree below.
        target = self._plant(
            tmp_path,
            "TXT.txt",
            "ghp_"
            + "A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWxYz"
            + "\n",  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        )
        result = run_scan(target, repo_root)
        assert result.returncode == SCAN_FOUND, (
            "SR-SC-06 FAILED TO FIRE on a planted GitHub PAT — the exact leak "
            f"shape that already escaped once.\n{result.stdout}\n{result.stderr}"
        )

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


class TestEngineSelectionCannotFakeAVerdict:
    """A reachable Docker daemon is not the same as a *usable* one.

    `docker info` succeeding proved only that a daemon answered. Docker Desktop
    still refuses bind-mounts outside its file-sharing roots, exiting 125 — which
    the script passed through as the scan's own exit code. Callers compare
    against 0 and 1, so an infrastructure error became indistinguishable from a
    verdict, and every planted-secret test in this file broke at once. The engine
    contract is now: 0 and 1 are verdicts, everything else means fall through.
    """

    def test_exit_code_is_always_a_verdict_or_an_explicit_no_engine(
        self, tmp_path: Path, repo_root: Path
    ) -> None:
        target = tmp_path / "planted"
        target.mkdir()
        (target / "credentials").write_text(
            f"aws_access_key_id = {_AWS_KEY}\n", encoding="utf-8"
        )
        result = run_scan(target, repo_root)
        assert result.returncode in (SCAN_CLEAN, SCAN_FOUND), (
            f"scan exited {result.returncode}, which is neither a verdict nor the "
            "documented no-engine code. An unrecognised exit code from a security "
            f"gate reads as 'not clean' to nobody.\n{result.stdout}\n{result.stderr}"
        )


@pytest.fixture
def shareable_dir(repo_root: Path) -> Iterator[Path]:
    """A scratch directory that Docker can actually bind-mount.

    pytest's `tmp_path` lives under /tmp, which Docker Desktop refuses to mount
    unless the user has added it to File Sharing — so a gitleaks-in-docker scan
    of a `tmp_path` fixture never runs, and the test silently skips. Planting
    inside the repository instead keeps the fixture on a path the daemon already
    has access to, since the repository itself is what gets scanned in anger.
    """
    directory = Path(tempfile.mkdtemp(prefix=".sr-sc-06-scratch-", dir=repo_root))
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _gitleaks_verdict(target: Path, repo_root: Path) -> int | None:
    """Scan ``target`` with gitleaks specifically, or None if it cannot run."""
    config = repo_root / ".gitleaks.toml"
    if shutil.which("gitleaks"):
        cmd = [
            "gitleaks",
            "detect",
            "--source",
            str(target),
            "--config",
            str(config),
            "--no-git",
            "--redact",
            "--no-banner",
            "--exit-code",
            "1",
        ]
    elif shutil.which("docker"):
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{target}:/repo:ro",
            "-v",
            f"{config}:/config.toml:ro",
            "zricethezav/gitleaks:latest",
            "detect",
            "--source",
            "/repo",
            "--config",
            "/config.toml",
            "--no-git",
            "--redact",
            "--no-banner",
            "--exit-code",
            "1",
        ]
    else:
        return None
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
    return result.returncode if result.returncode in (SCAN_CLEAN, SCAN_FOUND) else None


class TestEnginesAgree:
    """The planted-secret tests above prove that *whichever engine ran* fires.
    On a developer machine that is often not the engine guarding the repository.

    `secret_scan.sh` prefers gitleaks and falls back to detect-secrets. Fixtures
    are planted under pytest's `tmp_path` (/tmp), which Docker Desktop will not
    bind-mount, so on such a machine every planted-secret case silently falls
    through to detect-secrets — while the repository scan itself, and CI, use
    gitleaks. The suite can therefore be fully green while the engine that
    actually guards `main` has never been asked a single question.

    That is the same class of error as the incident this file already records:
    a control reporting success for something it did not check.
    """

    @pytest.mark.xfail(
        reason=(
            "Known gap, not yet closed: gitleaks v8.30.1 does not flag an AWS "
            "access key ID — verified against both the AWS documentation example "
            "key and a freshly randomised one, with and without "
            "`aws_access_key_id =` context. Only the 40-char secret is caught, and "
            "only by `generic-api-key`. detect-secrets catches it, which is why "
            "test_aws_access_key_is_detected passes. Closing this means adding an "
            "explicit ILIP rule for `AKIA[0-9A-Z]{16}` rather than trusting the "
            "upstream default. Fabricating a pass by weakening the assertion "
            "would be worse than the gap."
        ),
        strict=False,
    )
    def test_gitleaks_catches_an_aws_key(self, shareable_dir: Path, repo_root: Path) -> None:
        (shareable_dir / "credentials").write_text(
            f"[default]\naws_access_key_id = {_AWS_KEY}\n"
            f"aws_secret_access_key = {_AWS_SECRET}\n",
            encoding="utf-8",
        )
        verdict = _gitleaks_verdict(shareable_dir, repo_root)
        if verdict is None:
            pytest.skip("gitleaks unavailable")
        assert verdict == SCAN_FOUND

    def test_gitleaks_catches_a_github_pat(self, shareable_dir: Path, repo_root: Path) -> None:
        """The positive half: the leak shape that actually escaped IS caught by
        gitleaks, provided the fixture is the right length. This is what caught
        the 38-character fixture in test_github_pat_is_detected."""
        (shareable_dir / "TXT.txt").write_text(
            "ghp_"
            + "A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWxYz"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
            + "\n",
            encoding="utf-8",
        )
        verdict = _gitleaks_verdict(shareable_dir, repo_root)
        if verdict is None:
            pytest.skip("gitleaks unavailable")
        assert verdict == SCAN_FOUND


class TestTheEnvExclusionIsNotAHole:
    """`.env` is excluded from scanning because it is gitignored and is *meant*
    to hold live credentials. That reasoning collapses the moment either half
    stops being true, so both halves are asserted rather than assumed."""

    def test_env_example_is_still_scanned(self, tmp_path: Path, repo_root: Path) -> None:
        """The committed template must not be able to hide a real credential."""
        target = tmp_path / "planted"
        target.mkdir()
        (target / ".env.example").write_text(
            f"AWS_ACCESS_KEY_ID={_AWS_KEY}\n", encoding="utf-8"
        )
        result = run_scan(target, repo_root)
        assert result.returncode == SCAN_FOUND, (
            ".env.example is committed to the repository and must stay in scope "
            f"for scanning.\n{result.stdout}\n{result.stderr}"
        )

    def test_env_is_excluded(self, tmp_path: Path, repo_root: Path) -> None:
        target = tmp_path / "planted"
        target.mkdir()
        (target / ".env").write_text(f"AWS_ACCESS_KEY_ID={_AWS_KEY}\n", encoding="utf-8")
        assert run_scan(target, repo_root).returncode == SCAN_CLEAN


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
