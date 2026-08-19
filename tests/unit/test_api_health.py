"""HTTP surface: health, readiness, version, trace identity, security headers."""

from __future__ import annotations

import re
from typing import ClassVar

import pytest
from fastapi.testclient import TestClient

from ilip.api.app import create_app
from tests.conftest import make_settings

TRACE_RE = re.compile(r"\A[0-9a-f]{32}\Z")


@pytest.fixture
def client() -> TestClient:
    """A client for a deployment with an entirely empty secret store."""
    return TestClient(create_app(make_settings()))


class TestLiveness:
    def test_healthz_is_alive_with_no_configuration(self, client: TestClient) -> None:
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json()["status"] == "alive"

    def test_healthz_does_not_probe_dependencies(self, client: TestClient) -> None:
        """Liveness must not depend on Postgres: a DB blip would otherwise
        restart a healthy API and turn a partial outage into a total one."""
        body = client.get("/healthz").json()
        assert "dependencies" not in body


class TestReadiness:
    def test_unconfigured_dependencies_are_degraded_not_failed(
        self, client: TestClient
    ) -> None:
        """The empty-secret-store boot: alive, honest, and serving 200."""
        response = client.get("/readyz")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "degraded"
        states = {d["name"]: d["state"] for d in body["dependencies"]}
        assert states == {
            "postgres": "not_configured",
            "redis": "not_configured",
            "objectstore": "not_configured",
        }

    def test_configured_but_unreachable_dependency_returns_503(self) -> None:
        settings = make_settings(
            # Port 1 is reserved and closed: connection refused, immediately.
            postgres_dsn="postgresql://ilip:pw-that-is-long@127.0.0.1:1/ilip",  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
            readiness_timeout_seconds=2,
        )
        response = TestClient(create_app(settings)).get("/readyz")
        assert response.status_code == 503
        assert response.json()["status"] == "unavailable"

    def test_failure_detail_never_contains_the_credential(self) -> None:
        """SR-API-05/SR-OBS-05: driver errors embed the DSN. The response must not."""
        password = "tR0ub4dor-and-3"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        settings = make_settings(
            postgres_dsn=f"postgresql://ilip:{password}@127.0.0.1:1/ilip",  # gitleaks:allow
            readiness_timeout_seconds=2,
        )
        body = TestClient(create_app(settings)).get("/readyz").text
        assert password not in body
        assert "127.0.0.1" not in body

    def test_readiness_reports_a_count_not_a_capability_inventory(
        self, client: TestClient
    ) -> None:
        """An unauthenticated endpoint must not enumerate the deployment's blind
        spots: "which intel providers are switched off" is attacker-useful."""
        response = client.get("/readyz")
        assert isinstance(response.json()["degraded_capabilities"], int)
        text = response.text.lower()
        for leaked in ("virustotal", "safe_browsing", "phishtank", "urlscan", "oidc", "llm"):
            assert leaked not in text, f"/readyz disclosed capability {leaked!r}"


class TestVersion:
    def test_version_endpoint(self, client: TestClient) -> None:
        body = client.get("/version").json()
        assert body["version"]
        assert set(body) == {"version", "build_sha", "build_time"}


class TestTraceIdentity:
    def test_every_response_carries_a_trace_id(self, client: TestClient) -> None:
        trace_id = client.get("/healthz").headers["x-trace-id"]
        assert TRACE_RE.match(trace_id)

    def test_each_request_gets_a_distinct_trace_id(self, client: TestClient) -> None:
        first = client.get("/healthz").headers["x-trace-id"]
        second = client.get("/healthz").headers["x-trace-id"]
        assert first != second

    def test_inbound_trace_header_is_ignored_by_default(self, client: TestClient) -> None:
        """Default posture: the caller relays an attacker-influenced click, so an
        inbound trace ID would let an attacker merge into another identity's trace."""
        injected = "f" * 32
        returned = client.get("/healthz", headers={"X-Trace-Id": injected}).headers[
            "x-trace-id"
        ]
        assert returned != injected

    def test_inbound_trace_header_is_adopted_when_explicitly_trusted(self) -> None:
        settings = make_settings(trust_inbound_trace_header=True)
        client = TestClient(create_app(settings))
        supplied = "a1b2c3d4e5f60718293a4b5c6d7e8f90"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        returned = client.get("/healthz", headers={"X-Trace-Id": supplied}).headers[
            "x-trace-id"
        ]
        assert returned == supplied

    @pytest.mark.parametrize(
        "malformed",
        [
            "not-a-trace-id",
            "A1B2C3D4E5F60718293A4B5C6D7E8F90",  # uppercase  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
            "a1b2c3d4-e5f6-0718-293a-4b5c6d7e8f90",  # dashes
            "a" * 31,
            "a" * 33,
            "../../etc/passwd",
            "trace\nid: injected",  # log injection attempt
        ],
    )
    def test_malformed_inbound_trace_header_is_replaced(self, malformed: str) -> None:
        """Rejected, never normalised: one representation, no injection surface."""
        settings = make_settings(trust_inbound_trace_header=True)
        client = TestClient(create_app(settings))
        returned = client.get("/healthz", headers={"X-Trace-Id": malformed}).headers[
            "x-trace-id"
        ]
        assert returned != malformed
        assert TRACE_RE.match(returned)


class TestSecurityHeaders:
    def test_baseline_headers_present(self, client: TestClient) -> None:
        headers = client.get("/healthz").headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["x-frame-options"] == "DENY"
        assert headers["cache-control"] == "no-store"

    def test_hsts_only_outside_dev(self) -> None:
        dev = TestClient(create_app(make_settings(environment="dev")))
        assert "strict-transport-security" not in dev.get("/healthz").headers

        prod = TestClient(create_app(make_settings(environment="production")))
        assert "strict-transport-security" in prod.get("/healthz").headers


class TestAttackSurface:
    #: The only paths that answer without a credential. M2 added an
    #: authenticated surface; this set did not grow, and it is the one that
    #: matters — an unauthenticated route is reachable by the internet.
    UNAUTHENTICATED_PATHS: ClassVar[set[str]] = {"/healthz", "/readyz", "/version"}

    def test_the_unauthenticated_surface_is_three_read_only_endpoints(self) -> None:
        """SR-API-01. Enumerated from the OpenAPI schema rather than
        ``app.routes``: the schema is the supported, public description of the
        surface, and it stays correct as the framework's internal route objects
        change shape.

        M2 stage 3 added authenticated routes, so this no longer asserts the
        whole schema — it asserts that everything outside the health trio
        demands a credential, which is what the requirement is actually about.

        M3 added intake, and with it the case this now also pins: the app under
        test has *no database configured*, and every authenticated route still
        answers 401 rather than 503. A 503 to a caller who presented nothing
        would make each of these routes a health probe for the database.
        """
        client = TestClient(create_app(make_settings(environment="dev")))
        schema = client.get("/openapi.json").json()

        assert set(schema["paths"]) >= self.UNAUTHENTICATED_PATHS

        for path, operations in schema["paths"].items():
            if path in self.UNAUTHENTICATED_PATHS:
                methods = {m.upper() for m in operations}
                assert methods == {"GET"}, f"{path} is public and not read-only: {methods}"
                continue
            for method in operations:
                concrete = path.replace("{device_id}", "x").replace("{submission_id}", "x")
                response = client.request(method.upper(), concrete)
                assert response.status_code == 401, (
                    f"{method.upper()} {path} answered {response.status_code} "
                    "without a credential"
                )

    @pytest.mark.parametrize(
        "path",
        ["/submissions", "/api/v1/submissions", "/submit", "/api/v1/submit", "/analyze"],
    )
    def test_there_is_exactly_one_intake_path(self, client: TestClient, path: str) -> None:
        """M3 added `POST /v1/submissions`, and only that.

        The list is the set of paths a client — or a scanner — would guess.
        Each one 404s, so there is no convenience alias that could pick up a
        different dependency chain from the authenticated route. SR-API-01 is a
        statement about *every* submission path, and the cheapest way to keep it
        true is for there to be one.
        """
        assert client.post(path, json={"url": "https://example.invalid"}).status_code == 404

    def test_the_one_intake_path_demands_a_credential(self, client: TestClient) -> None:
        assert (
            client.post("/v1/submissions", json={"url": "https://example.invalid"}).status_code
            == 401
        )

    def test_openapi_and_docs_are_disabled_outside_dev(self) -> None:
        client = TestClient(create_app(make_settings(environment="production")))
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
