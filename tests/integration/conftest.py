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
