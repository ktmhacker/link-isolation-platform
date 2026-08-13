"""SR-AUD-03 against a real Postgres.

`tests/unit/audit/test_sr_aud_03_db_grants.py` asserts what the migration
*says*. This asserts what Postgres *does* with it, which is the only version
that settles the question: a grant statement nobody ever executed protects
nothing, and a REVOKE in a file that fails to apply reads exactly the same as one
that worked.

Postgres is on the internal `control` network and is deliberately not published
to the host, so these go through `docker compose exec` rather than a driver
connection. That is the same path an operator would use, which is a feature —
if this cannot reach the database, neither can an administrator debugging it.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]
SQL_PATH = REPO_ROOT / "deploy" / "sql" / "001_audit_append_only.sql"
COMPOSE_FILE = REPO_ROOT / "deploy" / "compose" / "docker-compose.yml"

#: One row to work against. The hashes are literals: this file is testing the
#: database's refusal to mutate rows, not the chain construction, and computing
#: a real hash here would couple a DB test to the Python encoder for no gain.
_SEED = """
INSERT INTO audit_event (
    seq, tenant_id, actor_type, actor_id, action, outcome,
    target_type, target_id, trace_id, at, prev_hash, entry_hash
) VALUES (
    1, 'tenant-1', 'user', 'alice', 'submission.created', 'success',
    'submission', 'sub-1', 'trace-1', now(),
    repeat('0', 64), repeat('a', 64)
) ON CONFLICT DO NOTHING;
"""


def psql(sql: str, *, user: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run SQL in the compose Postgres, as the owner unless told otherwise.

    The credentials are expanded by a shell *inside* the container, from the
    environment Compose already set there. Interpolating them from the host
    would put a password into an argv visible in `ps`.
    """
    command = [
        "docker",
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "--env-file",
        str(REPO_ROOT / ".env"),
        "exec",
        "-T",
        "postgres",
        "sh",
        "-c",
        'PGPASSWORD="$POSTGRES_PASSWORD" '
        'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
    ]
    if user:
        # SET ROLE rather than a separate connection: it drops to the app role's
        # privileges for this session, which is what the API's connection has.
        sql = f"SET ROLE {user};\n{sql}"
    return subprocess.run(command, input=sql, capture_output=True, text=True, check=False)


@pytest.fixture(scope="module", autouse=True)
def applied_migration(docker_available: bool) -> None:
    if not docker_available:
        pytest.skip("docker is not available")
    result = psql(SQL_PATH.read_text(encoding="utf-8"))
    if result.returncode != 0:
        pytest.fail(f"could not apply {SQL_PATH.name}: {result.stderr.strip()}")
    seeded = psql(_SEED)
    if seeded.returncode != 0:
        pytest.fail(f"could not seed audit_event: {seeded.stderr.strip()}")


class TestTheAppRoleCannotRewriteTheAuditLog:
    def test_the_app_role_can_insert(self) -> None:
        """The control has to leave the log writable, or the application cannot
        audit anything and the requirement defeats itself."""
        result = psql(
            """
            INSERT INTO audit_event (
                seq, tenant_id, actor_type, actor_id, action, outcome,
                target_type, target_id, trace_id, at, prev_hash, entry_hash
            ) VALUES (
                2, 'tenant-1', 'user', 'bob', 'auth.succeeded', 'success',
                'session', 'sess-1', 'trace-2', now(),
                repeat('a', 64), repeat('b', 64)
            ) ON CONFLICT DO NOTHING;
            """,
            user="ilip_app",
        )
        assert result.returncode == 0, result.stderr

    def test_the_app_role_can_select(self) -> None:
        result = psql("SELECT count(*) FROM audit_event;", user="ilip_app")
        assert result.returncode == 0, result.stderr

    def test_the_app_role_cannot_update(self) -> None:
        result = psql(
            "UPDATE audit_event SET actor_id = 'mallory' WHERE seq = 1;",
            user="ilip_app",
        )
        assert result.returncode != 0, "the app role was permitted to UPDATE audit_event"
        assert "permission denied" in result.stderr.lower() or "append-only" in result.stderr

    def test_the_app_role_cannot_delete(self) -> None:
        result = psql("DELETE FROM audit_event WHERE seq = 1;", user="ilip_app")
        assert result.returncode != 0, "the app role was permitted to DELETE from audit_event"
        assert "permission denied" in result.stderr.lower() or "append-only" in result.stderr

    def test_the_app_role_cannot_truncate(self) -> None:
        """TRUNCATE is not DELETE and is not covered by a row-level trigger; it
        has to be refused by the grant."""
        result = psql("TRUNCATE audit_event;", user="ilip_app")
        assert result.returncode != 0, "the app role was permitted to TRUNCATE audit_event"

    def test_the_row_is_still_there(self) -> None:
        """After all of the above: the record the attacker wanted gone."""
        result = psql("SELECT actor_id FROM audit_event WHERE seq = 1;", user="ilip_app")
        assert result.returncode == 0, result.stderr
        assert "alice" in result.stdout


class TestTheTriggerCatchesWhatGrantsCannot:
    """The owner has every privilege; the trigger is what stops it anyway.

    Not a defence against a determined superuser — they can drop the trigger —
    but the realistic failure is a migration that says GRANT ALL or an operator
    running a cleanup query, and this turns both into a loud error.
    """

    def test_even_the_owner_cannot_update(self) -> None:
        result = psql("UPDATE audit_event SET actor_id = 'mallory' WHERE seq = 1;")
        assert result.returncode != 0, "the owner rewrote an audit row"
        assert "append-only" in result.stderr

    def test_even_the_owner_cannot_delete(self) -> None:
        result = psql("DELETE FROM audit_event WHERE seq = 1;")
        assert result.returncode != 0, "the owner deleted an audit row"
        assert "append-only" in result.stderr


class TestTheSchemaHoldsTheChain:
    def test_a_duplicate_entry_hash_is_refused(self) -> None:
        """Two rows with the same hash would make the chain ambiguous exactly
        where a forged insert wants it to be."""
        result = psql(
            """
            INSERT INTO audit_event (
                seq, tenant_id, actor_type, actor_id, action, outcome,
                target_type, target_id, trace_id, at, prev_hash, entry_hash
            ) VALUES (
                99, 'tenant-1', 'user', 'mallory', 'ioc.promoted', 'success',
                'indicator', 'ind-1', 'trace-9', now(),
                repeat('0', 64), repeat('a', 64)
            );
            """,
            user="ilip_app",
        )
        assert result.returncode != 0, "a duplicate entry_hash was accepted"

    def test_an_unknown_actor_type_is_refused(self) -> None:
        result = psql(
            """
            INSERT INTO audit_event (
                seq, tenant_id, actor_type, actor_id, action, outcome,
                target_type, target_id, trace_id, at, prev_hash, entry_hash
            ) VALUES (
                98, 'tenant-1', 'wizard', 'mallory', 'ioc.promoted', 'success',
                'indicator', 'ind-2', 'trace-8', now(),
                repeat('0', 64), repeat('c', 64)
            );
            """,
            user="ilip_app",
        )
        assert result.returncode != 0, "an unconstrained actor_type was accepted"
