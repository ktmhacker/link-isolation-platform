"""FastAPI application factory.

M1 exposed health, readiness and version. M2 adds the authenticated surface —
sessions, device enrollment, the device-usage timeline, the audit log and the
allowlist — each route declaring the one permission it needs (`ilip.api.deps`).

Submission intake is still absent. It is M3, and it is not stubbed here: an
unauthenticated intake route, even a placeholder one, would violate SR-API-01
the moment it existed.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from ilip.__about__ import __version__
from ilip.api.middleware import SecurityHeadersMiddleware, TraceContextMiddleware
from ilip.api.routes import health, identity
from ilip.api.state import Store
from ilip.core.config import Environment, Settings, get_settings
from ilip.core.logging import configure_logging, get_logger

_log = get_logger("ilip.api")


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()
    configure_logging(resolved)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        _log_startup_report(resolved)
        yield
        _log.info("shutdown_complete")

    app = FastAPI(
        title="ILIP Control API",
        version=__version__,
        lifespan=lifespan,
        # Interactive docs render a schema derived from user-supplied models. It
        # is off outside dev by default; the dashboard (M9) is the supported UI.
        docs_url="/docs" if resolved.environment is Environment.dev else None,
        redoc_url=None,
        openapi_url="/openapi.json" if resolved.environment is Environment.dev else None,
    )
    app.state.settings = resolved
    # The M2 stand-in for the persistence layer. See ilip.api.state.
    app.state.store = Store()

    # Order matters: security headers wrap the trace middleware so headers are
    # applied to responses generated on error paths too.
    app.add_middleware(SecurityHeadersMiddleware, settings=resolved)
    app.add_middleware(TraceContextMiddleware, settings=resolved)

    app.include_router(health.router)
    app.include_router(identity.router)
    return app


def _log_startup_report(settings: Settings) -> None:
    """Announce, once, exactly what this deployment can and cannot do.

    This is the audit trail for graceful degradation: an operator reading the
    first ten lines of the log knows which capabilities are absent and what the
    platform does instead, without having to inspect the environment.
    """
    capabilities = settings.capabilities()
    degraded = [c for c in capabilities if not c.enabled]

    _log.info(
        "startup",
        environment=settings.environment.value,
        version=__version__,
        log_format=settings.resolved_log_format.value,
        capabilities_enabled=len(capabilities) - len(degraded),
        capabilities_total=len(capabilities),
    )
    for capability in degraded:
        _log.info(
            "capability_degraded",
            capability=capability.name,
            missing=list(capability.missing),
            behaviour=capability.degraded_behaviour,
            spec_ref=capability.spec_ref,
        )
    if degraded:
        _log.info(
            "degraded_mode_active",
            degraded_count=len(degraded),
            note=(
                "Every external credential is optional by design. The platform "
                "is fully functional without them; affected signals are recorded "
                "as degraded rather than silently omitted."
            ),
        )
