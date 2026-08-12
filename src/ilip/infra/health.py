"""Dependency readiness probes for the Compose skeleton.

Three properties matter here and each is a requirement, not a nicety:

* **Unconfigured is not unhealthy.** A dependency with no DSN reports
  ``not_configured``. The process still boots and stays live — that is the
  "empty secret store" requirement (M1 done-when). Readiness is *degraded*, not
  failed, so an operator can tell "nothing plugged in yet" apart from "the
  database is down".
* **Probes are time-boxed.** Readiness must never hang; each probe runs under
  ``readiness_timeout_seconds`` and probes run concurrently.
* **Failure detail never leaks credentials.** ``asyncpg`` and ``redis`` both put
  connection strings into exception text. Only the exception *type* and a fixed
  reason string are reported (SR-API-05, SR-OBS-05). The log scrubber is the
  second layer, not the first.
"""

from __future__ import annotations

import asyncio
import enum
import time
from dataclasses import dataclass
from typing import Any

from ilip.core.config import Settings
from ilip.core.logging import get_logger

__all__ = ["DependencyState", "DependencyStatus", "check_all", "overall_state"]

_log = get_logger(__name__)


class DependencyState(enum.StrEnum):
    ok = "ok"
    not_configured = "not_configured"
    unavailable = "unavailable"


@dataclass(frozen=True, slots=True)
class DependencyStatus:
    name: str
    state: DependencyState
    latency_ms: float | None = None
    #: A fixed, non-parameterised reason. Never interpolate exception text here.
    reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"name": self.name, "state": self.state.value}
        if self.latency_ms is not None:
            payload["latency_ms"] = round(self.latency_ms, 2)
        if self.reason is not None:
            payload["reason"] = self.reason
        return payload


async def check_all(settings: Settings) -> tuple[DependencyStatus, ...]:
    """Probe every dependency concurrently."""
    results = await asyncio.gather(
        _check_postgres(settings),
        _check_redis(settings),
        _check_objectstore(settings),
    )
    return tuple(results)


def overall_state(statuses: tuple[DependencyStatus, ...]) -> str:
    """``ok`` | ``degraded`` | ``unavailable``.

    ``unavailable`` (→ HTTP 503) requires a dependency that is *configured* and
    *not answering*. Missing configuration yields ``degraded`` (→ HTTP 200): the
    service is alive and correctly reporting that it has nothing wired up.
    """
    if any(s.state is DependencyState.unavailable for s in statuses):
        return "unavailable"
    if any(s.state is DependencyState.not_configured for s in statuses):
        return "degraded"
    return "ok"


async def _timed(
    name: str, settings: Settings, probe: Any, unconfigured: bool
) -> DependencyStatus:
    if unconfigured:
        return DependencyStatus(name=name, state=DependencyState.not_configured)
    started = time.perf_counter()
    try:
        await asyncio.wait_for(probe(), timeout=settings.readiness_timeout_seconds)
    except TimeoutError:
        return DependencyStatus(
            name=name,
            state=DependencyState.unavailable,
            latency_ms=(time.perf_counter() - started) * 1000,
            reason="probe timed out",
        )
    except Exception as exc:
        # Only the exception *class* is recorded. Its message may embed the DSN.
        _log.warning("dependency_probe_failed", dependency=name, error_type=type(exc).__name__)
        return DependencyStatus(
            name=name,
            state=DependencyState.unavailable,
            latency_ms=(time.perf_counter() - started) * 1000,
            reason=f"probe failed ({type(exc).__name__})",
        )
    return DependencyStatus(
        name=name,
        state=DependencyState.ok,
        latency_ms=(time.perf_counter() - started) * 1000,
    )


async def _check_postgres(settings: Settings) -> DependencyStatus:
    dsn = settings.postgres_dsn

    async def probe() -> None:
        import asyncpg  # imported lazily so an unconfigured deployment need not resolve it

        assert dsn is not None
        conn = await asyncpg.connect(dsn=dsn.get_secret_value())
        try:
            await conn.execute("SELECT 1")
        finally:
            await conn.close()

    return await _timed("postgres", settings, probe, unconfigured=dsn is None)


async def _check_redis(settings: Settings) -> DependencyStatus:
    url = settings.redis_url

    async def probe() -> None:
        from redis.asyncio import Redis

        assert url is not None
        client = Redis.from_url(url.get_secret_value())
        try:
            await client.ping()
        finally:
            await client.aclose()

    return await _timed("redis", settings, probe, unconfigured=url is None)


async def _check_objectstore(settings: Settings) -> DependencyStatus:
    endpoint = settings.objectstore_endpoint

    async def probe() -> None:
        import httpx

        assert endpoint is not None
        # MinIO's unauthenticated liveness endpoint. Credentials are deliberately
        # not used here: readiness must not depend on a working access key, and a
        # probe that authenticates is a probe that can leak one.
        async with httpx.AsyncClient(timeout=settings.readiness_timeout_seconds) as client:
            response = await client.get(f"{endpoint.rstrip('/')}/minio/health/live")
            response.raise_for_status()

    return await _timed("objectstore", settings, probe, unconfigured=endpoint is None)
