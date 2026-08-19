"""Engine construction and the connection lifecycle.

**An absent database is not a crash.** M1's standing requirement is that the
process boots and serves ``/healthz`` with an empty secret store, so
:func:`build_engine` returns ``None`` when no DSN is configured and the routes
that need storage answer 503. A missing dependency must look like a missing
dependency, not like a failed deployment.

**The application never creates its schema.** :func:`create_schema` exists for
the unit suite and for a throwaway dev database, and says so. In a real
deployment the DDL in ``deploy/sql/`` is applied by the schema *owner*, and the
role the API connects as holds no ``CREATE`` — because a role that can create a
table can drop the trigger that makes the audit log append-only (SR-AUD-03), and
then every guarantee above it is a preference rather than a control.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool, StaticPool

from ilip.core.config import Settings
from ilip.core.logging import get_logger
from ilip.db.tables import metadata

__all__ = ["async_dsn", "build_engine", "connection", "create_schema"]

_log = get_logger(__name__)

#: Driver prefixes we rewrite onto their async equivalents. A DSN is written by
#: an operator for `psql`, and demanding they learn SQLAlchemy's dialect+driver
#: spelling to configure a service is a footgun disguised as strictness.
_ASYNC_DRIVERS: dict[str, str] = {
    "postgresql": "postgresql+asyncpg",
    "postgres": "postgresql+asyncpg",
    "sqlite": "sqlite+aiosqlite",
}


def async_dsn(dsn: str) -> str:
    """Rewrite a plain DSN onto its async driver, leaving explicit ones alone."""
    scheme, separator, rest = dsn.partition("://")
    if not separator:
        return dsn
    if "+" in scheme:
        return dsn
    return f"{_ASYNC_DRIVERS.get(scheme, scheme)}://{rest}"


def build_engine(settings: Settings) -> AsyncEngine | None:
    """The application's engine, or ``None`` when no database is configured."""
    dsn = settings.postgres_dsn
    if dsn is None or not dsn.get_secret_value().strip():
        return None

    url = async_dsn(dsn.get_secret_value())
    if url.startswith("sqlite"):
        # The unit suite and a throwaway dev database. Production-like
        # environments refuse a SQLite DSN outright — see
        # `Settings._enforce_production_safety`.
        #
        # An in-memory database lives inside its connection, so every connection
        # has to be the *same* one or each gets its own empty copy;
        # `StaticPool` is what makes that true. A file-backed one is shared
        # already, and `NullPool` keeps each connection short-lived, which
        # avoids a pooled connection outliving the event loop that opened it.
        in_memory = ":memory:" in url or url.endswith("sqlite+aiosqlite://")
        return create_async_engine(
            url,
            poolclass=StaticPool if in_memory else NullPool,
            echo=False,
            future=True,
        )

    return create_async_engine(
        url,
        # Bounded, and small. The API is stateless and scales horizontally; a
        # large per-replica pool multiplies into a connection count Postgres
        # refuses, and the failure arrives as intermittent 500s under load.
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_pool_max_overflow,
        pool_pre_ping=True,
        pool_recycle=1800,
        # The DSN embeds a password. Echoing statements would put bound
        # parameters — session hashes, token hashes — into the log stream.
        echo=False,
        future=True,
    )


async def create_schema(engine: AsyncEngine) -> None:
    """Create every table. **Tests and disposable dev databases only.**

    Deliberately not called from :func:`ilip.api.app.create_app`. See the module
    docstring: the deployed application connects as a role that cannot do this,
    and the moment it could, SR-AUD-03 would be advisory.
    """
    async with engine.begin() as conn:
        await conn.run_sync(metadata.create_all)


@asynccontextmanager
async def connection(engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    """One transaction per request.

    Committed on a clean return, rolled back on any exception. A request that
    raises after writing half of what it meant to write must not leave the half
    behind — most of all on the intake path, where "submission row written, job
    never enqueued" is a submission that is queued forever.
    """
    async with engine.begin() as conn:
        yield conn
