"""End-to-end assertions against the running Stage-1 Compose stack.

M1's deliverable is not "the code compiles" — it is a deployment whose *shape*
is a security control. These tests assert the shape: the control network has no
route off-host, only the API is published, the API container is unprivileged and
read-only, and the whole thing is honest about what it cannot do.
"""

from __future__ import annotations

import socket
from typing import Any

import httpx
import pytest

from tests.integration.conftest import docker_inspect

pytestmark = pytest.mark.integration


class TestServiceHealth:
    def test_liveness(self, api: httpx.Client) -> None:
        response = api.get("/healthz")
        assert response.status_code == 200
        assert response.json()["status"] == "alive"

    def test_all_dependencies_reachable(self, api: httpx.Client) -> None:
        """With Compose up, all three infrastructure services must be `ok` —
        this is what distinguishes a working stack from one that merely booted."""
        response = api.get("/readyz")
        body = response.json()
        states = {d["name"]: d["state"] for d in body["dependencies"]}
        assert states == {"postgres": "ok", "redis": "ok", "objectstore": "ok"}, body
        assert response.status_code == 200
        assert body["status"] == "ok"

    def test_stack_runs_with_an_empty_external_secret_store(self, api: httpx.Client) -> None:
        """No ILIP_*_API_KEY is set in Compose. The stack is fully up anyway and
        says so: every optional capability is reported degraded."""
        body = api.get("/readyz").json()
        assert body["degraded_capabilities"] > 0

    def test_version_is_reported(self, api: httpx.Client) -> None:
        assert api.get("/version").json()["version"]


class TestPublishedSurface:
    """SPEC.md §12.1: the network topology is the boundary."""

    @pytest.mark.parametrize(
        ("service", "port"),
        [("postgres", 5432), ("redis", 6379), ("minio", 9000), ("minio-console", 9001)],
    )
    def test_backing_services_are_not_published(self, service: str, port: int) -> None:
        """Only the API is reachable from the host. A published Postgres port is
        how a "local only" development stack becomes an internet-facing database."""
        with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=2):
            pass

    def test_api_is_bound_to_loopback_only(self) -> None:
        container = docker_inspect("container", "ilip-api-1")
        bindings = container["NetworkSettings"]["Ports"]["8000/tcp"]
        assert bindings, "API port is not published at all"
        for binding in bindings:
            assert binding["HostIp"] == "127.0.0.1", (
                f"API published on {binding['HostIp']} — Stage 1 is loopback-only"
            )


class TestNetworkIsolation:
    def test_control_network_has_no_route_off_host(self) -> None:
        network = docker_inspect("network", "ilip_control")
        assert network["Internal"] is True, (
            "the control network must be internal: Postgres, Redis and MinIO have "
            "no reason to reach the internet, and an internal network is what "
            "makes exfiltration from a compromised container fail closed"
        )

    def test_detonation_network_does_not_exist_yet(self) -> None:
        """Milestone discipline, asserted. The detonation and egress networks
        arrive in M4 *with* the tests that prove the isolation they promise."""
        import subprocess

        result = subprocess.run(
            ["docker", "network", "ls", "--format", "{{.Name}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        names = set(result.stdout.split())
        assert "ilip_detonation" not in names
        assert "ilip_egress" not in names


class TestContainerHardening:
    def test_api_container_is_read_only(self) -> None:
        container = docker_inspect("container", "ilip-api-1")
        assert container["HostConfig"]["ReadonlyRootfs"] is True

    def test_api_container_drops_all_capabilities(self) -> None:
        host_config = container_host_config()
        assert host_config["CapDrop"] == ["ALL"]
        assert not host_config.get("CapAdd")

    def test_api_container_cannot_gain_privileges(self) -> None:
        host_config = container_host_config()
        assert "no-new-privileges:true" in (host_config.get("SecurityOpt") or [])

    def test_api_container_is_not_privileged(self) -> None:
        assert container_host_config()["Privileged"] is False

    def test_api_runs_as_a_non_root_user(self) -> None:
        container = docker_inspect("container", "ilip-api-1")
        user = str(container["Config"]["User"])
        assert user not in ("", "0", "root", "0:0"), "API container runs as root"


def container_host_config() -> dict[str, Any]:
    config: dict[str, Any] = docker_inspect("container", "ilip-api-1")["HostConfig"]
    return config


class TestLoggingDiscipline:
    def test_startup_log_declares_degraded_capabilities(self) -> None:
        """SR-OBS-04: an operator reading the first lines of the log learns what
        this deployment cannot do, without inspecting the environment."""
        import subprocess

        result = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                "deploy/compose/docker-compose.yml",
                "logs",
                "--no-color",
                "api",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert "capability_degraded" in result.stdout, result.stdout[-2000:]
        assert "degraded_mode_active" in result.stdout

    def test_container_logs_contain_no_credentials(self) -> None:
        """The DSN is passed to the API as an environment variable and appears in
        driver errors. It must never appear in the log stream (SR-OBS-05)."""
        import os
        import subprocess

        password = os.environ.get("POSTGRES_PASSWORD")
        if not password:
            pytest.skip("POSTGRES_PASSWORD not exported into the test environment")
        result = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                "deploy/compose/docker-compose.yml",
                "logs",
                "--no-color",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert password not in result.stdout
