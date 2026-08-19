"""Shared test fixtures.

The important one is :func:`isolated_env`. ``Settings`` reads ``.env`` by
default, and a developer's real ``.env`` sitting in the repo root would silently
supply credentials to tests that exist specifically to prove the platform works
*without* them. Every settings object in the suite is therefore built with
``_env_file=None`` and a scrubbed environment.

From M3 the suite also needs a database. It gets a file-backed SQLite one, fresh
per test, through the *real* engine and the *real* repositories — not a mock.
What SQLite cannot carry is the half of the persistence layer that is roles and
grants: SR-AUD-03's append-only guarantee is a Postgres GRANT and a Postgres
trigger, so it is verified in ``tests/integration/`` against the real database
and only its *intent* is checked here. Everything else — the statements, the
tenant filter, the chain — is the same code on both.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from ilip.audit.chain import AuditEvent
from ilip.core.config import Environment, Settings, get_settings
from ilip.db.repositories import Repositories
from ilip.identity.device_sessions import DeviceSession, LogonType, open_device_session
from ilip.identity.devices import (
    Device,
    DeviceIdentifiers,
    EnrollmentCredentialKind,
    enroll_device,
    issue_enrollment_credential,
)
from ilip.identity.rbac import Permission, PrincipalKind, Role
from ilip.identity.sessions import issue_session
from ilip.identity.tokens import mint_machine_token

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Remove every ILIP_* variable and reset the settings cache."""
    for key in list(os.environ):
        if key.startswith("ILIP_"):
            monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def make_settings(**overrides: Any) -> Settings:
    """Build Settings without touching the on-disk .env."""
    return Settings(_env_file=None, **overrides)  # type: ignore[call-arg]


@pytest.fixture
def settings() -> Settings:
    """Settings as they are on a completely fresh, secret-less deployment."""
    return make_settings()


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


# ---------------------------------------------------------------------------
# The database-backed application, as the suite builds it
# ---------------------------------------------------------------------------
#
# The helpers below are synchronous wrappers around async work, and that is
# deliberate. `TestClient` runs the application in an event loop of its own, on
# its own thread; a test that was itself a coroutine would be driving one loop
# while the application ran in another. Seeding through `asyncio.run` keeps the
# two apart: the seeding loop has finished before the client's begins, and
# `NullPool` means no connection outlives the loop that opened it.


@pytest.fixture(scope="session")
def schema_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The schema, built once per run.

    Creating ten tables and nine indexes costs about four tenths of a second in
    SQLite, almost all of it fsync. Paid once per test it dominates the suite;
    paid once per run it disappears. Every test still gets its own untouched
    copy — this is a template, not a shared database.
    """
    from ilip.db.engine import build_engine, create_schema

    path = tmp_path_factory.mktemp("schema") / "template.db"
    engine = build_engine(make_settings(postgres_dsn=f"sqlite+aiosqlite:///{path}"))
    assert engine is not None
    asyncio.run(create_schema(engine))
    asyncio.run(engine.dispose())
    return path


@pytest.fixture
def db_url(tmp_path: Path, schema_template: Path) -> str:
    """A fresh SQLite file per test, copied from the template.

    File-backed rather than in-memory because a pooled in-memory database lives
    inside one connection owned by whichever loop opened it. A file is shared by
    definition, so the seeding done here and the requests made through
    `TestClient` see the same rows.
    """
    target = tmp_path / "ilip.db"
    shutil.copyfile(schema_template, target)
    return f"sqlite+aiosqlite:///{target}"


@pytest.fixture
def api_settings(db_url: str) -> Settings:
    """Settings for an application with storage and single-process abuse controls."""
    return make_settings(postgres_dsn=db_url)


@pytest.fixture
def api_app(api_settings: Settings) -> Any:
    """A real application on a real (if small) database."""
    from ilip.api.app import create_app

    return create_app(api_settings)


def run_with_repositories(app: Any, work: Any, *, tenant_id: str = "default") -> Any:
    """Run one coroutine factory against a fresh transaction.

    Every seeding helper goes through here, so the suite exercises the same
    data-access layer the application does. A fixture that inserted rows with
    its own SQL would be testing the schema and asserting nothing about the code
    that has to read it back.
    """

    async def _run() -> Any:
        async with app.state.engine.begin() as conn:
            return await work(Repositories(conn, tenant_id=tenant_id))

    return asyncio.run(_run())


def seed_user_session(
    app: Any,
    *,
    role: Role,
    subject_id: str = "alice",
    tenant_id: str = "default",
    device_id: str | None = None,
    logon_session_id: str | None = None,
    kind: PrincipalKind = PrincipalKind.human_oidc,
    created_at: dt.datetime | None = None,
) -> str:
    """Start a session server-side and return the identifier to present."""
    at = created_at or dt.datetime.now(dt.UTC)
    session_id, record = issue_session(
        subject_id=subject_id,
        role=role,
        kind=kind,
        now=at,
        device_id=device_id,
        logon_session_id=logon_session_id,
    )
    run_with_repositories(app, lambda r: r.insert_session(record), tenant_id=tenant_id)
    return session_id


def seed_machine_token(
    app: Any,
    *,
    scopes: frozenset[Permission],
    subject_id: str = "integration-1",
    tenant_id: str = "default",
    environment: Environment = Environment.dev,
    issued_at: dt.datetime | None = None,
    expires_at: dt.datetime | None = None,
    revoked: bool = False,
) -> str:
    """Mint a machine token, store the record, return the one-time plaintext."""
    at = issued_at or dt.datetime.now(dt.UTC)
    minted = mint_machine_token(
        subject_id=subject_id,
        issued_by="admin-1",
        issuer_role=Role.admin,
        scopes=scopes,
        environment=environment,
        expires_at=expires_at or (at + dt.timedelta(days=1)),
        now=at,
    )
    record = minted.record.revoke(now=at) if revoked else minted.record
    run_with_repositories(app, lambda r: r.insert_token(record), tenant_id=tenant_id)
    return minted.plaintext


def seed_device(
    app: Any,
    *,
    device_id: str,
    tenant_id: str = "default",
    fingerprint: str | None = None,
    machine_sid: str | None = "S-1-5-21-1",
    hostname: str = "LAPTOP-01",
) -> Device:
    """An enrolled device, created through the real enrollment path."""
    at = dt.datetime.now(dt.UTC)
    secret, credential = issue_enrollment_credential(
        kind=EnrollmentCredentialKind.admin_issued,
        tenant_id=tenant_id,
        issued_by="admin-1",
        now=at,
        credential_id=f"cred-for-{device_id}",
    )
    device, _ = enroll_device(
        presented_secret=secret,
        credential=credential,
        identifiers=DeviceIdentifiers(machine_sid=machine_sid, hostname=hostname),
        pubkey_fingerprint=fingerprint or (device_id * 64)[:64],
        now=at,
        device_id=device_id,
    )

    async def _store(repos: Repositories) -> None:
        await repos.insert_enrollment_credential(credential)
        await repos.consume_enrollment_credential(credential.credential_id, at=at)
        await repos.insert_device(device)

    run_with_repositories(app, _store, tenant_id=tenant_id)
    return device


def seed_enrollment_credential(
    app: Any, *, credential_id: str, tenant_id: str = "default"
) -> str:
    """An unspent enrollment credential; returns the one-time secret."""
    at = dt.datetime.now(dt.UTC)
    secret, credential = issue_enrollment_credential(
        kind=EnrollmentCredentialKind.admin_issued,
        tenant_id=tenant_id,
        issued_by="admin-1",
        now=at,
        credential_id=credential_id,
    )
    run_with_repositories(
        app, lambda r: r.insert_enrollment_credential(credential), tenant_id=tenant_id
    )
    return secret


def seed_device_session(
    app: Any,
    *,
    device_id: str,
    identity_id: str,
    logon_session_id: str,
    tenant_id: str = "default",
    started_at: dt.datetime | None = None,
) -> DeviceSession:
    session = open_device_session(
        device_id=device_id,
        identity_id=identity_id,
        logon_session_id=logon_session_id,
        logon_type=LogonType.interactive,
        now=started_at or dt.datetime.now(dt.UTC),
    )
    run_with_repositories(app, lambda r: r.insert_device_session(session), tenant_id=tenant_id)
    return session


def audit_events(app: Any, *, tenant_id: str = "default") -> list[AuditEvent]:
    """The whole chain, as stored."""
    result = run_with_repositories(app, lambda r: r.audit_events(), tenant_id=tenant_id)
    return list(result)
