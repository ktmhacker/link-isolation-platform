"""Fixtures for the Compose-backed suite.

These tests assume the stack is already up (``make test-integration`` or the CI
`integration` job brings it up). They never start it themselves: a test that
silently boots infrastructure hides the fact that the deployment is what is
under test.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

pytestmark = pytest.mark.integration

API_BASE = os.environ.get("ILIP_TEST_API_BASE", "http://127.0.0.1:8000")
COMPOSE_PROJECT = "ilip"


def _port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@pytest.fixture(scope="session")
def api_base() -> str:
    parsed = urlsplit(API_BASE)
    if not _port_open(parsed.hostname or "127.0.0.1", parsed.port or 8000):
        pytest.fail(
            f"the ILIP stack is not listening on {API_BASE}. Bring it up first:\n"
            "    make compose-up\n"
            "or run the whole suite with 'make test-integration'."
        )
    return API_BASE


@pytest.fixture(scope="session")
def api(api_base: str) -> Iterator[httpx.Client]:
    with httpx.Client(base_url=api_base, timeout=10.0) as client:
        yield client


@pytest.fixture(scope="session")
def docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return (
        subprocess.run(
            ["docker", "info"],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )


def docker_inspect(kind: str, name: str) -> dict[str, Any]:
    """`docker <kind> inspect <name>` as a dict, or fail with the raw error."""
    result = subprocess.run(
        ["docker", kind, "inspect", name],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.fail(f"docker {kind} inspect {name} failed: {result.stderr.strip()}")
    payload = json.loads(result.stdout)
    assert isinstance(payload, list) and payload
    return dict(payload[0])


REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "deploy" / "compose" / "docker-compose.yml"


def compose_exec(
    service: str, command: str, *, stdin: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Run a shell command inside a compose service.

    Credentials are expanded by a shell *inside* the container, from the
    environment Compose already set there. Interpolating them from the host
    would put a password into an argv visible in `ps`.
    """
    return subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "--env-file",
            str(REPO_ROOT / ".env"),
            "exec",
            "-T",
            service,
            "sh",
            "-c",
            command,
        ],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


#: As the database owner unless `role` names another. `SET ROLE` rather than a
#: separate connection: it drops to that role's privileges for the session,
#: which is what the API's own connection has.
_PSQL = (
    'PGPASSWORD="$POSTGRES_PASSWORD" '
    'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" '
    # Read by 000_app_role.sql. Expanded inside the container from the
    # environment Compose already set there, so no credential reaches an argv.
    '-v app_password="$POSTGRES_APP_PASSWORD" -v db_name="$POSTGRES_DB"'
)


def psql(sql: str, *, role: str | None = None) -> subprocess.CompletedProcess[str]:
    if role:
        sql = f"SET ROLE {role};\n{sql}"
    return compose_exec("postgres", _PSQL, stdin=sql)


def redis_cli(command: str) -> subprocess.CompletedProcess[str]:
    """Run redis-cli inside the redis container, authenticating from its own env."""
    return compose_exec("redis", f'redis-cli --no-auth-warning -a "$REDIS_PASSWORD" {command}')


def compose_logs(service: str | None = None) -> str:
    """Container logs, read the way every other compose call here reads them.

    `--env-file` is not optional. The compose file requires POSTGRES_USER and
    friends, and Compose resolves `.env` relative to the *project* directory —
    which defaults to the compose file's own directory, `deploy/compose/`, not
    the repository root. Without it the command fails on interpolation and
    returns empty output, which reads to a caller as "the log said nothing"
    rather than as "the command did not run".
    """
    command = [
        "docker",
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "--env-file",
        str(REPO_ROOT / ".env"),
        "logs",
        "--no-color",
    ]
    if service:
        command.append(service)
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        pytest.fail(f"docker compose logs failed: {result.stderr.strip()}")
    return result.stdout


def env_value(name: str) -> str | None:
    """Read one variable from the generated `.env`.

    The suite reads the file rather than the process environment. A test that
    skips unless somebody remembered to export a variable is a test that
    silently does not run — and `test_container_logs_contain_no_credentials`
    is the assertion that the deployment does not leak its own database
    password, which is precisely the one that must not be optional.
    """
    path = REPO_ROOT / ".env"
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith(f"{name}="):
            return stripped.split("=", 1)[1]
    return None
