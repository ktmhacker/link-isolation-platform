"""SR-API-02: all DB access parameterised; no string-built SQL.

The requirement's verification method is a *static analysis gate*, which is
``scripts/check_sql.py``. This file tests the gate in both directions — a clean
tree it must pass, and planted statements it must reject — and then runs it over
the real source, because a gate nothing has made fire is not yet a gate.

Injection does not arrive as a deliberate concatenation. It arrives as an
f-string in a filter that "only ever takes an enum", six months before somebody
routes a query parameter into that enum. The gate therefore refuses the shape
rather than trying to judge each case, and the planted cases below are the
shapes.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

import pytest

from scripts.check_sql import check_file, check_tree, main

pytestmark = pytest.mark.security

SRC = Path(__file__).resolve().parents[2] / "src"


class TestTheRealSourceIsClean:
    def test_no_string_built_sql_in_the_application(self) -> None:
        problems = check_tree(SRC)
        assert not problems, "\n".join(str(problem) for problem in problems)

    def test_the_gate_exits_zero_on_the_repository(self) -> None:
        assert main(["check_sql.py", str(SRC)]) == 0

    def test_the_scan_actually_visited_files(self) -> None:
        """A gate pointed at the wrong directory reports success forever."""
        assert list(SRC.rglob("*.py"))


class TestThePlantedCasesAreRejected:
    """One planted case per shape the gate exists to refuse."""

    PLANTED: ClassVar[dict[str, str]] = {
        "f_string_execute": """
def q(conn, user_id):
    conn.execute(f"SELECT * FROM submission WHERE identity_id = '{user_id}'")
""",
        "concatenated_statement": """
def q(conn, name):
    statement = "SELECT * FROM device WHERE hostname = '" + name + "'"
    conn.execute(statement)
""",
        "percent_formatting": """
def q(conn, table):
    conn.execute("SELECT * FROM %s" % table)
""",
        "format_call": """
def q(conn, column):
    conn.execute("SELECT {} FROM device".format(column))
""",
        "text_with_a_variable": """
from sqlalchemy import text

def q(conn, statement):
    conn.execute(text(statement))
""",
        "joined_fragments": """
def q(conn, columns):
    conn.execute("SELECT " + ", ".join(columns) + " FROM device")
""",
    }

    @pytest.mark.parametrize("name", sorted(PLANTED))
    def test_it_is_caught(self, tmp_path: Path, name: str) -> None:
        planted = tmp_path / f"{name}.py"
        planted.write_text(self.PLANTED[name], encoding="utf-8")
        problems = check_file(planted)
        assert problems, f"the gate did not catch {name}"

    @pytest.mark.parametrize("name", sorted(PLANTED))
    def test_the_gate_exits_non_zero(self, tmp_path: Path, name: str) -> None:
        planted = tmp_path / f"{name}.py"
        planted.write_text(self.PLANTED[name], encoding="utf-8")
        assert main(["check_sql.py", str(planted)]) == 1


class TestTheCleanCasesArePermitted:
    """The gate must not be so blunt that the supported patterns fail it.

    A gate that refuses correct code gets suppressed, and a suppressed gate
    protects nothing.
    """

    CLEAN: ClassVar[dict[str, str]] = {
        "bound_parameters": """
from sqlalchemy import text

def q(conn, key):
    conn.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": key})
""",
        "core_constructs": """
from sqlalchemy import select

def q(conn, table, tenant_id):
    conn.execute(select(table).where(table.c.tenant_id == tenant_id))
""",
        "an_f_string_that_is_not_sql": """
def message(name):
    return f"device {name} is not enrolled"
""",
        "implicit_literal_concatenation": """
from sqlalchemy import text

def q(conn):
    conn.execute(text("SELECT 1 "
                      "FROM device"))
""",
    }

    @pytest.mark.parametrize("name", sorted(CLEAN))
    def test_it_is_permitted(self, tmp_path: Path, name: str) -> None:
        clean = tmp_path / f"{name}.py"
        clean.write_text(self.CLEAN[name], encoding="utf-8")
        problems = check_file(clean)
        assert not problems, "\n".join(str(problem) for problem in problems)


class TestTheGateReportsUsefully:
    def test_a_problem_names_the_file_and_the_line(self, tmp_path: Path) -> None:
        planted = tmp_path / "planted.py"
        planted.write_text(
            '\ndef q(conn, x):\n    conn.execute(f"SELECT {x}")\n', encoding="utf-8"
        )
        problem = check_file(planted)[0]
        assert problem.path == planted
        assert problem.line == 3
        assert str(problem).startswith(str(planted))
