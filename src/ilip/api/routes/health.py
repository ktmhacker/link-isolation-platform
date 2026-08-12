"""Health, readiness and version endpoints.

Deliberately unauthenticated (probes run before auth exists) and therefore
deliberately terse. They report *state*, never configuration:

* no DSNs, hostnames or credentials;
* no list of which optional intel providers are configured — that is a map of
  the deployment's blind spots and is an information-disclosure gift to an
  attacker. The detailed capability report goes to the startup log, and gets an
  admin-authenticated endpoint in M2.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request, Response, status

from ilip.__about__ import BUILD_SHA, BUILD_TIME, __version__
from ilip.core.config import Settings
from ilip.infra.health import check_all, overall_state

router = APIRouter(tags=["health"])


def _settings(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


@router.get("/healthz", summary="Liveness")
async def healthz(request: Request) -> dict[str, Any]:
    """Liveness only: is this process running?

    Never probes dependencies. A liveness check that depends on Postgres will
    restart a healthy API during a database blip and turn a partial outage into
    a total one.
    """
    return {
        "status": "alive",
        "service": _settings(request).service_name,
        "version": __version__,
    }


@router.get("/readyz", summary="Readiness")
async def readyz(request: Request, response: Response) -> dict[str, Any]:
    """Readiness: are configured dependencies answering?

    ``degraded`` (HTTP 200) means something is not configured — expected on a
    fresh, secret-less boot. ``unavailable`` (HTTP 503) means something that *is*
    configured is not answering.
    """
    settings = _settings(request)
    statuses = await check_all(settings)
    state = overall_state(statuses)

    if state == "unavailable":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {
        "status": state,
        "dependencies": [s.as_dict() for s in statuses],
        # A count, not a list: enough for an operator dashboard, useless to an
        # attacker profiling which enrichment is switched off.
        "degraded_capabilities": len(settings.degraded_capabilities()),
    }


@router.get("/version", summary="Build identity")
async def version() -> dict[str, str]:
    return {"version": __version__, "build_sha": BUILD_SHA, "build_time": BUILD_TIME}
