"""Dependency probes (SR-API-05, SR-OBS-05).

Two things are being proved:

1. *Not configured* and *broken* are different states. Conflating them is how a
   platform ends up refusing to start because an optional credential is absent.
2. A probe failure never carries the credential that failed. Both asyncpg and
   redis-py put the whole connection string into their exception text.
"""

from __future__ import annotations

import pytest

from ilip.infra.health import (
    DependencyState,
    DependencyStatus,
    check_all,
    overall_state,
)
from tests.conftest import make_settings

# Port 1 is reserved and never listening: connection refused, immediately, with
# no reliance on a firewall dropping packets (which would make this test slow).
CLOSED_POSTGRES = "postgresql://ilip:tR0ub4dor-and-3@127.0.0.1:1/ilip"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
CLOSED_REDIS = "redis://:tR0ub4dor-and-3@127.0.0.1:1/0"
CLOSED_OBJECTSTORE = "http://127.0.0.1:1"


class TestUnconfiguredIsNotUnhealthy:
    async def test_empty_secret_store_yields_not_configured(self) -> None:
        statuses = await check_all(make_settings())
        assert {s.name for s in statuses} == {"postgres", "redis", "objectstore"}
        assert all(s.state is DependencyState.not_configured for s in statuses)

    async def test_unconfigured_probe_records_no_latency(self) -> None:
        """Nothing was dialled, so reporting a latency would be a fiction."""
        statuses = await check_all(make_settings())
        assert all(s.latency_ms is None for s in statuses)


class TestFailureReporting:
    @pytest.mark.parametrize(
        ("field", "value", "name"),
        [
            ("postgres_dsn", CLOSED_POSTGRES, "postgres"),
            ("redis_url", CLOSED_REDIS, "redis"),
            ("objectstore_endpoint", CLOSED_OBJECTSTORE, "objectstore"),
        ],
    )
    async def test_configured_but_unreachable_is_unavailable(
        self, field: str, value: str, name: str
    ) -> None:
        settings = make_settings(**{field: value}, readiness_timeout_seconds=3)
        status = next(s for s in await check_all(settings) if s.name == name)
        assert status.state is DependencyState.unavailable
        assert status.reason is not None

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("postgres_dsn", CLOSED_POSTGRES),
            ("redis_url", CLOSED_REDIS),
        ],
    )
    async def test_failure_reason_carries_no_credential_or_host(
        self, field: str, value: str
    ) -> None:
        settings = make_settings(**{field: value}, readiness_timeout_seconds=3)
        for status in await check_all(settings):
            rendered = str(status.as_dict())
            assert "tR0ub4dor-and-3" not in rendered
            assert "127.0.0.1" not in rendered

    async def test_reason_names_only_the_exception_class(self) -> None:
        settings = make_settings(postgres_dsn=CLOSED_POSTGRES, readiness_timeout_seconds=3)
        status = next(s for s in await check_all(settings) if s.name == "postgres")
        assert status.reason is not None
        assert status.reason.startswith("probe failed (")
        # A class name, not a message: no spaces inside the parentheses.
        detail = status.reason.split("(", 1)[1].rstrip(")")
        assert " " not in detail


class TestOverallState:
    def _status(self, name: str, state: DependencyState) -> DependencyStatus:
        return DependencyStatus(name=name, state=state)

    def test_all_ok(self) -> None:
        assert overall_state((self._status("postgres", DependencyState.ok),)) == "ok"

    def test_any_unconfigured_is_degraded(self) -> None:
        statuses = (
            self._status("postgres", DependencyState.ok),
            self._status("redis", DependencyState.not_configured),
        )
        assert overall_state(statuses) == "degraded"

    def test_unavailable_dominates_unconfigured(self) -> None:
        """A dependency that was configured and is not answering is the more
        serious signal, and must not be masked by an unconfigured neighbour."""
        statuses = (
            self._status("postgres", DependencyState.unavailable),
            self._status("redis", DependencyState.not_configured),
        )
        assert overall_state(statuses) == "unavailable"

    def test_empty_set_is_ok(self) -> None:
        assert overall_state(()) == "ok"
