"""FastAPI application factory.

M1 exposed health, readiness and version. M2 added the authenticated identity
surface. M3 adds submission intake, and with it the three pieces of
infrastructure the platform had been deferring: the database, the queue, and
the abuse controls.

**Everything is optional at boot and nothing is optional at use.** The process
starts with no Postgres and no Redis — that is M1's standing requirement, and
``/healthz`` answers on an empty secret store. What changes is what the intake
path does about it: it fails closed with 503 rather than accepting work it
cannot record or enqueue, and the startup report says so in as many words. An
abuse control that cannot be consulted does not mean "allow".

**The single-process backends are refused outside dev.** An in-memory rate
limiter is correct for one replica and silently wrong for two — each enforces
its own half of the limit, so the effective rate is double the configured one
and nothing reports a problem. In production-like environments the absence of
Redis therefore disables intake instead of pretending to limit it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI

from ilip.__about__ import __version__
from ilip.api.errors import install_error_handlers
from ilip.api.middleware import (
    RequestLimitsMiddleware,
    SecurityHeadersMiddleware,
    TraceContextMiddleware,
)
from ilip.api.routes import health, identity, submissions
from ilip.core.config import Environment, Settings, get_settings
from ilip.core.logging import configure_logging, get_logger
from ilip.db.engine import build_engine
from ilip.intake.limits import (
    CounterStore,
    InMemoryCounterStore,
    LimitScope,
    RateLimit,
    RateLimiter,
)
from ilip.intake.queue import InMemoryJobQueue, JobQueue
from ilip.intake.redis_backend import RedisCounterStore, RedisStreamQueue, build_redis_client

_log = get_logger("ilip.api")


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()
    configure_logging(resolved)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        _log_startup_report(resolved, app)
        yield
        # Connections are closed on the way out so a reload does not leave the
        # database holding sessions that will never be used again.
        if app.state.engine is not None:
            await app.state.engine.dispose()
        if app.state.redis is not None:
            await app.state.redis.aclose()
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
    app.state.engine = build_engine(resolved)

    redis_client = build_redis_client(resolved)
    app.state.redis = redis_client
    app.state.queue = _build_queue(resolved, redis_client)
    app.state.rate_limiter = _build_rate_limiter(resolved, redis_client)

    install_error_handlers(app)

    # Order matters. Middleware added last runs first, so the trace context is
    # bound before anything else — including the request-limits refusals, which
    # put the trace id into their own error bodies.
    app.add_middleware(SecurityHeadersMiddleware, settings=resolved)
    app.add_middleware(RequestLimitsMiddleware, settings=resolved)
    app.add_middleware(TraceContextMiddleware, settings=resolved)

    app.include_router(health.router)
    app.include_router(identity.router)
    app.include_router(submissions.router)
    return app


def _single_process_backends_allowed(settings: Settings) -> bool:
    """Whether a dict may stand in for Redis.

    Only in dev and test. See the module docstring: the failure mode of the
    in-memory backends is not an error, it is a limit that quietly enforces
    itself at the wrong number.
    """
    return not settings.environment.is_production_like


def _build_queue(settings: Settings, redis_client: Any | None) -> JobQueue | None:
    if redis_client is not None:
        return RedisStreamQueue(
            redis_client,
            stream=settings.queue_stream,
            group=settings.queue_consumer_group,
        )
    if _single_process_backends_allowed(settings):
        return InMemoryJobQueue()
    return None


def _build_rate_limiter(settings: Settings, redis_client: Any | None) -> RateLimiter | None:
    counters: CounterStore
    if redis_client is not None:
        counters = RedisCounterStore(redis_client)
    elif _single_process_backends_allowed(settings):
        counters = InMemoryCounterStore()
    else:
        return None

    return RateLimiter(
        counters,
        {
            LimitScope.user: RateLimit(settings.rate_limit_user_per_minute, 60),
            LimitScope.device: RateLimit(settings.rate_limit_device_per_minute, 60),
            LimitScope.tenant: RateLimit(settings.rate_limit_tenant_per_minute, 60),
        },
    )


def _log_startup_report(settings: Settings, app: FastAPI) -> None:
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

    _log_intake_posture(settings, app)


def _log_intake_posture(settings: Settings, app: FastAPI) -> None:
    """State plainly whether submissions can be accepted, and on what.

    Written as its own line because "intake is off" is an operational fact an
    operator needs at a glance, and because the in-memory fallback must never be
    something a deployment discovers by measuring its own rate limit.
    """
    storage = "postgres" if app.state.engine is not None else "absent"
    if app.state.redis is not None:
        backend = "redis"
    elif app.state.queue is not None:
        backend = "in_memory_single_process"
    else:
        backend = "absent"

    intake_ready = app.state.engine is not None and app.state.queue is not None
    _log.info(
        "intake_posture",
        intake_ready=intake_ready,
        storage=storage,
        queue_and_limits=backend,
        detonation_concurrency_cap=settings.detonation_concurrency_cap,
        queue_max_depth=settings.queue_max_depth,
    )
    if backend == "in_memory_single_process":
        _log.warning(
            "single_process_abuse_controls",
            note=(
                "Redis is not configured. Rate limits and the job queue are "
                "held in this process only: with more than one API replica each "
                "enforces its own share of every limit, and the supervisor sees "
                "no jobs at all. Permitted in dev and test; refused elsewhere."
            ),
        )
    if not intake_ready:
        _log.warning(
            "intake_disabled",
            note=(
                "POST /v1/submissions will answer 503. Intake fails closed: "
                "accepting work that cannot be recorded or enqueued would "
                "report success for an analysis that will never happen."
            ),
        )
