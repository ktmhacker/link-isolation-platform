#!/usr/bin/env python3
"""Static gate: no SQL is built from strings.

Implements SR-API-02, whose verification method is "static analysis gate". Run
over the application source:

    python scripts/check_sql.py src

Injection does not arrive as a deliberate concatenation. It arrives as an
f-string in a filter that "only ever takes an enum", six months before someone
routes a query parameter into that enum. So this refuses the *shape* rather than
trying to judge each case:

* a call to ``text()`` whose argument is anything but a plain string literal —
  no f-string, no ``%``, no ``+``, no ``.format()``, no name;
* a call to ``.execute()`` or ``.exec_driver_sql()`` whose first argument is a
  computed string;
* any string literal that reads as SQL and is assembled at runtime, wherever it
  appears — including one built into a variable that is passed somewhere else
  three lines later.

Bound parameters are the supported way to vary a statement, and they are not
detected here because they are not string operations. A statement that genuinely
must vary in structure — a column name, a sort direction — belongs in a
SQLAlchemy Core construct, which is what :mod:`ilip.db.repositories` uses
throughout.

Deliberately dependency-free: it parses with :mod:`ast` so it runs in CI before
anything is installed.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass
from pathlib import Path

#: Calls whose argument is a statement, and which therefore must receive a
#: literal.
_STATEMENT_CALLS = frozenset({"text", "execute", "exec_driver_sql", "executemany"})

#: Enough to recognise a string as SQL without flagging every sentence in a
#: docstring. Matched case-insensitively at a word boundary against the start of
#: the string, which is where a statement's verb is.
_SQL_VERBS = (
    "select ",
    "insert ",
    "update ",
    "delete ",
    "drop ",
    "alter ",
    "create ",
    "truncate ",
    "grant ",
    "revoke ",
)


@dataclass(frozen=True)
class Problem:
    path: Path
    line: int
    detail: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.detail}"


def _is_literal_string(node: ast.expr) -> bool:
    """Whether this expression is a plain string constant.

    An implicitly concatenated literal (``"SELECT a "\n"FROM b"``) parses as one
    ``Constant`` and is fine. An explicit ``+`` does not, and is not.
    """
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _looks_like_sql(text: str) -> bool:
    stripped = text.lstrip().lower()
    return any(stripped.startswith(verb) for verb in _SQL_VERBS)


def _computed_string_kind(node: ast.expr) -> str | None:
    """Name the way this expression builds a string, or ``None`` if it does not."""
    if isinstance(node, ast.JoinedStr):
        return "an f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return "%-formatting"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return "concatenation"
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"format", "join"}
    ):
        return f".{node.func.attr}()"
    return None


def _contains_sql_literal(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if (
            isinstance(child, ast.Constant)
            and isinstance(child.value, str)
            and _looks_like_sql(child.value)
        ):
            return True
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: Path) -> None:
        self.path = path
        self.problems: list[Problem] = []

    def visit_Call(self, node: ast.Call) -> None:  # ast's visitor API names the methods
        name = _called_name(node)
        if name in _STATEMENT_CALLS and node.args:
            argument = node.args[0]
            kind = _computed_string_kind(argument)
            if kind is not None:
                self.problems.append(
                    Problem(
                        self.path,
                        argument.lineno,
                        f"{name}() receives a statement built with {kind}. "
                        "Pass a literal with bound parameters, or build the "
                        "statement with SQLAlchemy Core.",
                    )
                )
            elif name == "text" and not _is_literal_string(argument):
                self.problems.append(
                    Problem(
                        self.path,
                        argument.lineno,
                        "text() receives a non-literal. A statement assembled "
                        "elsewhere is a statement this gate cannot check.",
                    )
                )
        self.generic_visit(node)

    def visit_JoinedStr(
        self, node: ast.JoinedStr
    ) -> None:  # ast's visitor API names the methods
        if _contains_sql_literal(node):
            self.problems.append(
                Problem(self.path, node.lineno, "an f-string that reads as SQL")
            )
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:  # ast's visitor API names the methods
        if isinstance(node.op, (ast.Add, ast.Mod)) and _contains_sql_literal(node):
            self.problems.append(
                Problem(
                    self.path,
                    node.lineno,
                    "SQL assembled with string concatenation or %-formatting",
                )
            )
        self.generic_visit(node)


def _called_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def check_file(path: Path) -> list[Problem]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as exc:  # pragma: no cover - a syntax error fails elsewhere too
        return [Problem(path, exc.lineno or 0, f"could not parse: {exc.msg}")]
    visitor = _Visitor(path)
    visitor.visit(tree)
    return visitor.problems


def check_tree(root: Path) -> list[Problem]:
    problems: list[Problem] = []
    for path in sorted(root.rglob("*.py")):
        problems.extend(check_file(path))
    return problems


def main(argv: list[str]) -> int:
    roots = [Path(arg) for arg in argv[1:]] or [Path("src")]
    problems: list[Problem] = []
    for root in roots:
        if not root.exists():
            print(f"no such path: {root}", file=sys.stderr)
            return 2
        problems.extend(check_tree(root) if root.is_dir() else check_file(root))

    if problems:
        print(f"SR-API-02 FAILED: {len(problems)} string-built statement(s)\n")
        for problem in problems:
            print(str(problem))
        print(
            "\nEvery statement belongs in ilip.db.repositories, built with "
            "SQLAlchemy Core and bound parameters."
        )
        return 1

    scanned = ", ".join(str(r) for r in roots)
    print(f"SR-API-02 OK: no string-built SQL ({scanned})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
