"""The audit log is write-only from the app's DB role — SR-AUD-03.

The requirement's verification method is *DB grant assertions*. These assert
what the migration says; `tests/integration` asserts that Postgres actually
enforces it, because a grant statement that is never executed proves nothing.
Both halves are needed and neither substitutes for the other — this file would
pass if the file were never applied, and the integration test would pass if the
grants were right for the wrong reason.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

SQL_PATH = Path(__file__).resolve().parents[3] / "deploy" / "sql" / "001_audit_append_only.sql"


@pytest.fixture(scope="module")
def sql() -> str:
    assert SQL_PATH.is_file(), f"missing migration: {SQL_PATH}"
    return SQL_PATH.read_text(encoding="utf-8")


def _statements(sql: str) -> list[str]:
    """Statements with comments stripped, so a commented-out GRANT cannot pass."""
    without_comments = re.sub(r"--[^\n]*", "", sql)
    return [s.strip() for s in without_comments.split(";") if s.strip()]


class TestTheApplicationRoleCannotRewriteHistory:
    def test_the_app_role_is_granted_insert_and_select(self, sql: str) -> None:
        grants = [s for s in _statements(sql) if s.upper().startswith("GRANT")]
        audit_grants = [g for g in grants if "audit_event" in g and "ilip_app" in g]
        assert audit_grants, "the app role is granted nothing on audit_event"

        granted = " ".join(audit_grants).upper()
        assert "INSERT" in granted
        assert "SELECT" in granted

    @pytest.mark.parametrize("forbidden", ["UPDATE", "DELETE", "TRUNCATE", "ALL"])
    def test_the_app_role_is_never_granted_a_rewriting_privilege(
        self, sql: str, forbidden: str
    ) -> None:
        """`GRANT ALL` is included: it is the realistic way this regresses — a
        later migration written by someone in a hurry, not a deliberate
        `GRANT DELETE`."""
        grants = [
            s
            for s in _statements(sql)
            if s.upper().startswith("GRANT") and "audit_event" in s and "ilip_app" in s
        ]
        for grant in grants:
            privileges = grant.upper().split(" ON ")[0]
            assert forbidden not in privileges, (
                f"the app role is granted {forbidden} on audit_event: {grant.strip()}"
            )

    def test_existing_privileges_are_revoked_before_being_granted(self, sql: str) -> None:
        """Without the REVOKE, re-running against a database where someone once
        ran GRANT ALL would leave the old privilege in place — grants are
        additive."""
        statements = _statements(sql)
        revoke_index = next(
            (
                i
                for i, s in enumerate(statements)
                if s.upper().startswith("REVOKE") and "ilip_app" in s
            ),
            None,
        )
        grant_index = next(
            (
                i
                for i, s in enumerate(statements)
                if s.upper().startswith("GRANT") and "ilip_app" in s
            ),
            None,
        )
        assert revoke_index is not None, "no REVOKE for the app role"
        assert grant_index is not None
        assert revoke_index < grant_index, "REVOKE must precede GRANT or it undoes it"

    def test_public_is_revoked(self, sql: str) -> None:
        """PUBLIC is granted implicitly on some objects; leaving it would make
        the app-role grants irrelevant."""
        assert any(
            s.upper().startswith("REVOKE") and "PUBLIC" in s.upper() and "audit_event" in s
            for s in _statements(sql)
        )


class TestTheTriggerIsTheSecondLayer:
    def test_update_and_delete_raise(self, sql: str) -> None:
        upper = sql.upper()
        assert "BEFORE UPDATE ON AUDIT_EVENT" in upper
        assert "BEFORE DELETE ON AUDIT_EVENT" in upper
        assert "RAISE EXCEPTION" in upper

    def test_the_trigger_reports_insufficient_privilege(self, sql: str) -> None:
        """So a caller sees an authorisation failure rather than a generic
        error that might be retried."""
        assert "insufficient_privilege" in sql

    def test_triggers_are_dropped_before_creation(self, sql: str) -> None:
        """`CREATE TRIGGER IF NOT EXISTS` does not exist in Postgres. A re-run
        that skipped the trigger would leave the table unprotected while
        reporting success."""
        for name in ("audit_event_no_update", "audit_event_no_delete"):
            assert f"DROP TRIGGER IF EXISTS {name}" in sql


class TestTheSchemaSupportsTheChain:
    def test_the_chain_columns_exist(self, sql: str) -> None:
        for column in ("prev_hash", "entry_hash", "seq"):
            assert column in sql, f"audit_event has no {column} column"

    def test_entry_hash_is_unique(self, sql: str) -> None:
        """Two rows with the same hash would make the chain ambiguous at that
        point, which is exactly what a forged insert wants.

        Matched on the constraint rather than on the column's inline modifier:
        M3 moved it to a named table constraint when the primary key became
        composite, and a test that only recognises one spelling of a control is
        a test that fails when the control is refactored and passes when it is
        removed.
        """
        assert re.search(
            r"entry_hash\s+CHAR\(64\)\s+NOT NULL\s+UNIQUE"
            r"|UNIQUE\s*\(\s*entry_hash\s*\)",
            sql,
            re.IGNORECASE,
        )

    def test_the_primary_key_is_per_tenant(self, sql: str) -> None:
        """The chain is per tenant and each starts at sequence 0, so a global
        `seq` primary key collides the moment a second tenant writes its first
        entry — found by the two-tenant isolation suite in M3."""
        assert re.search(r"PRIMARY KEY\s*\(\s*tenant_id\s*,\s*seq\s*\)", sql, re.IGNORECASE)

    def test_the_actor_and_outcome_columns_are_constrained(self, sql: str) -> None:
        assert "CHECK (actor_type IN ('user', 'machine', 'system'))" in sql
        assert "CHECK (outcome IN ('success', 'failure'))" in sql

    def test_investigation_queries_are_indexed(self, sql: str) -> None:
        """Everything a principal did, and everything on a device, bounded by
        time — an audit log too slow to query is one nobody queries."""
        assert "audit_event_actor_at_idx" in sql
        assert "audit_event_device_at_idx" in sql
        assert "audit_event_trace_idx" in sql

    def test_the_migration_is_transactional(self, sql: str) -> None:
        """A half-applied migration that created the table but not the trigger
        would be an append-only log that accepts deletes."""
        statements = _statements(sql)
        assert statements[0].upper() == "BEGIN"
        assert statements[-1].upper() == "COMMIT"
