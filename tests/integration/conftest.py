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
    'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
)


def psql(sql: str, *, role: str | None = None) -> subprocess.CompletedProcess[str]:
    if role:
        sql = f"SET ROLE {role};\n{sql}"
    return compose_exec("postgres", _PSQL, stdin=sql)


def redis_cli(command: str) -> subprocess.CompletedProcess[str]:
    """Run redis-cli inside the redis container, authenticating from its own env."""
    return compose_exec("redis", f'redis-cli --no-auth-warning -a "$REDIS_PASSWORD" {command}')
