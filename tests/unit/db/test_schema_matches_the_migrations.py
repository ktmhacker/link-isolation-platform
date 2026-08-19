"""The binding and the migrations describe the same schema.

``src/ilip/db/tables.py`` is what the application binds against and what the
unit suite builds on SQLite. ``deploy/sql/`` is what an operator applies to
Postgres. Nothing keeps them in step except this file.

That is worth a test of its own because of *how* the two drift. A column added
to the SQLAlchemy tables and not to the migration works perfectly in every unit
test — SQLite creates it from the binding — and fails on the first production
request with ``UndefinedColumn``. A column added to the migration and not to the
binding is worse: it works everywhere and is simply never written, so the data
is missing and nothing reports it.

The comparison is on **column names per table**, not on types. Type spellings
legitimately differ (``TEXT`` against SQLAlchemy's ``Text``, ``JSONB`` against a
dialect variant), and a test that compared them would fail on cosmetics while
passing on the drift that matters.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from ilip.db import tables

pytestmark = pytest.mark.security

MIGRATIONS = Path(__file__).resolve().parents[3] / "deploy" / "sql"

_CREATE_TABLE = re.compile(
    r"CREATE TABLE (?:IF NOT EXISTS )?(?P<name>\w+)\s*\((?P<body>.*?)\n\);",
    re.IGNORECASE | re.DOTALL,
)

#: Lines inside a CREATE TABLE that declare something other than a column.
_NOT_A_COLUMN = re.compile(
    r"^(PRIMARY|UNIQUE|CHECK|CONSTRAINT|FOREIGN|EXCLUDE)\b", re.IGNORECASE
)


def sql_without_comments(path: Path) -> str:
    """The statements alone.

    The `--` comments in these files discuss the grants at length — "no DELETE
    and no TRUNCATE" among them — so a check that reads the raw text finds the
    words it is looking for in the prose explaining why they are absent.
    """
    lines = (line.split("--", 1)[0] for line in path.read_text(encoding="utf-8").split("\n"))
    return "\n".join(lines)


def migration_columns() -> dict[str, set[str]]:
    """Every table the migrations create, and its column names."""
    found: dict[str, set[str]] = {}
    for path in sorted(MIGRATIONS.glob("*.sql")):
        text = path.read_text(encoding="utf-8")
        for match in _CREATE_TABLE.finditer(text):
            columns: set[str] = set()
            for raw in match.group("body").split("\n"):
                line = raw.split("--", 1)[0].strip().rstrip(",")
                if not line or _NOT_A_COLUMN.match(line):
                    continue
                columns.add(line.split()[0].strip('"'))
            found.setdefault(match.group("name"), set()).update(columns)
    return found


@pytest.fixture(scope="module")
def from_migrations() -> dict[str, set[str]]:
    parsed = migration_columns()
    assert parsed, "no CREATE TABLE statements were parsed — the walk is broken"
    return parsed


class TestEveryTableHasAMigration:
    def test_the_binding_declares_no_table_the_migrations_do_not_create(
        self, from_migrations: dict[str, set[str]]
    ) -> None:
        """A table only SQLAlchemy knows about exists in the unit suite and
        nowhere else."""
        missing = {t.name for t in tables.metadata.sorted_tables} - set(from_migrations)
        assert not missing, f"tables with no migration: {sorted(missing)}"

    def test_the_migrations_create_no_table_the_binding_cannot_read(
        self, from_migrations: dict[str, set[str]]
    ) -> None:
        """A table only the migration knows about is a table nothing writes to,
        which fails silently rather than loudly."""
        unbound = set(from_migrations) - {t.name for t in tables.metadata.sorted_tables}
        assert not unbound, f"tables with no binding: {sorted(unbound)}"


class TestEveryColumnAgrees:
    @pytest.mark.parametrize(
        "table_name",
        sorted(t.name for t in tables.metadata.sorted_tables),
    )
    def test_the_columns_match(
        self, table_name: str, from_migrations: dict[str, set[str]]
    ) -> None:
        bound = {column.name for column in tables.metadata.tables[table_name].columns}
        declared = from_migrations[table_name]

        assert bound - declared == set(), (
            f"{table_name}: bound but not in the migration: {sorted(bound - declared)}"
        )
        assert declared - bound == set(), (
            f"{table_name}: in the migration but not bound: {sorted(declared - bound)}"
        )


class TestTheAuditTableStaysWhereItsProtectionIs:
    def test_it_is_created_by_the_append_only_migration(self) -> None:
        """`audit_event` is created in 001 alongside its trigger and its
        narrower grant, and deliberately not repeated in 002. Two CREATE TABLE
        statements for one table is how a re-run ends up with the columns but
        not the trigger.
        """
        first = (MIGRATIONS / "001_audit_append_only.sql").read_text(encoding="utf-8")
        second = (MIGRATIONS / "002_core_schema.sql").read_text(encoding="utf-8")
        assert "CREATE TABLE IF NOT EXISTS audit_event" in first
        assert "CREATE TABLE IF NOT EXISTS audit_event" not in second


class TestTheApplicationRoleHoldsNoDelete:
    """SR-AUD-03's neighbour: nothing the API does needs a row removed.

    Sessions are revoked by setting a column, devices retired by setting a
    column, submissions never removed. Retention is a privileged out-of-band
    job. A grant asserted here rather than assumed, because the realistic
    regression is a later migration saying GRANT ALL.
    """

    def test_no_migration_grants_delete_or_truncate_to_the_app_role(self) -> None:
        for path in sorted(MIGRATIONS.glob("*.sql")):
            for statement in sql_without_comments(path).split(";"):
                if "GRANT" not in statement.upper() or "ilip_app" not in statement:
                    continue
                grant = statement.upper().split("ON", 1)[0]
                assert "DELETE" not in grant, f"{path.name} grants DELETE to ilip_app"
                assert "TRUNCATE" not in grant, f"{path.name} grants TRUNCATE to ilip_app"
                assert "ALL" not in grant, f"{path.name} grants ALL to ilip_app"

    def test_no_migration_grants_create_to_the_app_role(self) -> None:
        """A role that can create a table can drop the trigger that makes the
        audit log append-only."""
        for path in sorted(MIGRATIONS.glob("*.sql")):
            for statement in sql_without_comments(path).split(";"):
                upper = statement.upper()
                if "GRANT" not in upper or "ILIP_APP" not in upper:
                    continue
                assert "CREATE" not in upper.split("ON", 1)[0]

    def test_the_app_role_is_given_a_login_by_the_first_migration(self) -> None:
        """Until M3 the API connected as the database owner, so every grant in
        001 applied to a role it was not using: correct migration, unprotected
        system. The role has to be able to log in for any of it to matter.
        """
        script = (MIGRATIONS / "000_app_role.sql").read_text(encoding="utf-8")
        assert "ALTER ROLE ilip_app WITH LOGIN PASSWORD :'app_password'" in script
        assert "REVOKE CREATE ON SCHEMA public FROM ilip_app" in script

    def test_the_password_is_a_psql_variable_not_interpolated_text(self) -> None:
        """Interpolating it into the SQL would put the credential into the file,
        into the shell's argv, and into whatever logs the statement."""
        script = (MIGRATIONS / "000_app_role.sql").read_text(encoding="utf-8")
        assert "PASSWORD '" not in script

    def test_nothing_is_mounted_into_the_image_init_hook(self) -> None:
        """The idiomatic arrangement, and one this repository cannot use: a bind
        mount carries the host's file modes, git tracks only the executable bit,
        and a checkout whose umask produced 0770 gives a container that reports
        `Permission denied` and never becomes healthy. `make migrate` is the
        single path instead.
        """
        compose = (MIGRATIONS.parent / "compose" / "docker-compose.yml").read_text(
            encoding="utf-8"
        )
        active = [
            line
            for line in compose.splitlines()
            if "docker-entrypoint-initdb.d" in line and not line.lstrip().startswith("#")
        ]
        assert not active, f"an init-hook mount is active: {active}"
