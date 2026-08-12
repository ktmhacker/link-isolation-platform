"""Structural checks that no credential can become a committed default.

This is deliberately independent of the gitleaks/detect-secrets pass in
``test_sr_sc_06_secret_scanning.py``. Those tools find things that *look like*
credentials. These assertions find the more dangerous kind: a plausible-looking
default such as ``POSTGRES_PASSWORD=ilip`` that no entropy-based scanner will
ever flag, and that ships to production the first time someone forgets to
override it.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

COMPOSE = Path("deploy/compose/docker-compose.yml")

#: `KEY=value` or `KEY: value` where the key looks credential-shaped and the
#: value is a literal rather than a `${VAR}` reference.
_HARDCODED = re.compile(
    r"""^\s*-?\s*
        (?P<key>[A-Za-z_][A-Za-z0-9_]*
                (?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|TOKEN|CREDENTIAL))
        \s*[:=]\s*
        (?P<value>[^\s#$][^\s#]*)""",
    re.VERBOSE | re.MULTILINE | re.IGNORECASE,
)


class TestNoCommittedEnvFile:
    @pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
    def test_dotenv_is_not_committed(self, repo_root: Path) -> None:
        """.env holds live local credentials and must never be tracked.

        This asks git what is *tracked*, not whether the file exists. An earlier
        version failed whenever `.env` was present at all — but `make dev-env`
        creates it deliberately, so the check fired for every developer who had
        completed setup. Its own failure text conceded as much, telling the
        reader to go run `git ls-files` to find out the real answer. A control
        that cries wolf on the happy path is one people learn to skip past, and
        this suite already carries the scar of a token that got committed while
        the gates were nominally green.
        """
        tracked = subprocess.run(
            ["git", "ls-files", "--error-unmatch", ".env"],
            capture_output=True,
            text=True,
            cwd=repo_root,
            check=False,
        )
        assert tracked.returncode != 0, (
            ".env is TRACKED BY GIT. It holds live local credentials. Remove it "
            "from the index with 'git rm --cached .env' and rotate anything it "
            "contained — assume every value in it is compromised."
        )

    def test_example_env_exists_and_documents_optionality(self, repo_root: Path) -> None:
        content = (repo_root / ".env.example").read_text(encoding="utf-8")
        assert "OPTIONAL" in content
        assert "MUST NEVER CONTAIN" in content


class TestNoHardcodedCredentials:
    @pytest.mark.parametrize(
        "relative",
        [
            "deploy/compose/docker-compose.yml",
            "deploy/images/api.Dockerfile",
            ".env.example",
        ],
    )
    def test_credential_settings_are_environment_references(
        self, repo_root: Path, relative: str
    ) -> None:
        path = repo_root / relative
        content = path.read_text(encoding="utf-8")
        offenders = [
            f"{relative}:{content[: m.start()].count(chr(10)) + 1}: "
            f"{m.group('key')}={m.group('value')}"
            for m in _HARDCODED.finditer(content)
            if m.group("value") not in ("", '""', "''")
            and "CHANGE_ME" not in m.group("value").upper()
        ]
        assert not offenders, (
            "credential-shaped setting with a literal value — use ${VAR} so the "
            "value comes from the (gitignored) .env:\n" + "\n".join(offenders)
        )

    def test_compose_defines_no_default_passwords(self, repo_root: Path) -> None:
        """`${POSTGRES_PASSWORD:-ilip}` is the specific trap: it boots without a
        .env, so nobody notices the credential is a constant."""
        content = (repo_root / COMPOSE).read_text(encoding="utf-8")
        defaulted = re.findall(r"\$\{([A-Z_]*(?:PASSWORD|SECRET|KEY)[A-Z_]*):-[^}]*\}", content)
        assert not defaulted, f"Compose supplies fallback credentials for: {defaulted}"


class TestSourceTreeHygiene:
    def test_no_secretstr_field_has_a_non_none_default(self, repo_root: Path) -> None:
        """A literal default on a ``SecretStr`` field is a shipped credential.

        Parsed rather than pattern-matched: a regex over source is exactly the
        kind of check that quietly stops matching after a reformat, and a
        security assertion that silently stops asserting is the worst outcome
        available. The AST walk covers the whole package, so a second settings
        module added later is checked without anyone remembering to update this.
        """
        offenders: list[str] = []
        for path in sorted((repo_root / "src").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.AnnAssign) or node.value is None:
                    continue
                if "SecretStr" not in ast.unparse(node.annotation):
                    continue
                default = ast.unparse(node.value)
                if default != "None":
                    target = ast.unparse(node.target)
                    offenders.append(f"{path.relative_to(repo_root)}: {target} = {default}")
        assert not offenders, "SecretStr fields with a non-None default:\n" + "\n".join(
            offenders
        )

    def test_the_ast_walk_actually_inspected_secretstr_fields(self, repo_root: Path) -> None:
        """Guard against the check above passing because it found nothing."""
        found = 0
        for path in (repo_root / "src").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            found += sum(
                1
                for node in ast.walk(tree)
                if isinstance(node, ast.AnnAssign)
                and "SecretStr" in ast.unparse(node.annotation)
            )
        assert found >= 5, (
            f"expected the settings model to declare SecretStr fields, saw {found}"
        )

    def test_gitignore_covers_key_material(self, repo_root: Path) -> None:
        content = (repo_root / ".gitignore").read_text(encoding="utf-8")
        for pattern in (".env", "*.pem", "*.key", "secrets/"):
            assert pattern in content, f".gitignore is missing {pattern!r}"
