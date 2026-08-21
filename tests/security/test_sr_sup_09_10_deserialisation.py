"""SR-SUP-09 and SR-SUP-10 — what the supervisor is not allowed to do.

    SR-SUP-09 — Deserialisation MUST be JSON-only; `pickle`, `yaml.load`,
    `eval`, `exec`, and dynamic import of result content are forbidden.
    Verification: static check (CI grep/AST rule) + code review gate.
    SR-SUP-10 — SUP-1 MUST NOT parse HTML, execute JS, or decode images; those
    happen in AN-1/PREV-1. Verification: dependency inventory of the SUP-1 image.

An **AST rule, not a grep**, and the difference is the point. A grep for
``eval(`` misses ``getattr(builtins, "ev" + "al")``, and — more importantly for a
codebase with this much prose — it fires on the word "eval" in a comment
explaining why there is no eval. Walking the tree asks about code, which is what
the requirement is about.

The scope is both packages, not just the supervisor's. ``ilip.detonation`` runs
*inside* the sandbox where a deserialisation bug is less catastrophic — the
attacker is already there — but the contract module is imported by both sides,
and a ``pickle.loads`` added to it would be a control-plane bug wearing a
sandbox's clothes.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

#: The packages that touch result content. `ilip.egress` is excluded: it handles
#: bytes on a socket and is covered by its own SR-EGW tests.
GUARDED_PACKAGES = ("src/ilip/supervisor", "src/ilip/detonation")

#: Calls that turn data into code or into arbitrary objects.
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__", "execfile", "input"})

#: Modules whose mere import in these packages is the finding. `yaml` is here
#: even though `yaml.safe_load` exists: the requirement names YAML, and a
#: codebase that imports it is one careless call from `yaml.load`.
FORBIDDEN_IMPORTS = frozenset(
    {
        "pickle",
        "cPickle",
        "dill",
        "shelve",
        "marshal",
        "yaml",
        "jsonpickle",
        # SR-SUP-10: the supervisor must not parse HTML or decode images.
        "html.parser",
        "xml.etree.ElementTree",
        "lxml",
        "bs4",
        "BeautifulSoup",
        "PIL",
        "cv2",
        "imageio",
    }
)

#: Attribute calls that are forbidden regardless of how the module was imported.
FORBIDDEN_ATTRIBUTES = frozenset({"loads", "load"})
FORBIDDEN_ATTRIBUTE_OWNERS = frozenset({"pickle", "yaml", "marshal", "dill", "shelve"})


def python_files() -> list[Path]:
    files: list[Path] = []
    for package in GUARDED_PACKAGES:
        files.extend(sorted(Path(package).rglob("*.py")))
    return files


def test_the_scan_actually_finds_files() -> None:
    """A static check over an empty file list passes vacuously and forever."""
    files = python_files()
    assert len(files) >= 8, f"expected both packages to be populated, found {files}"


@pytest.mark.parametrize("path", python_files(), ids=lambda p: str(p))
class TestNoDangerousConstructs:
    def test_no_forbidden_call(self, path: Path) -> None:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offences = [
            f"{path}:{node.lineno} calls {node.func.id}()"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in FORBIDDEN_CALLS
        ]
        assert offences == []

    def test_no_forbidden_import(self, path: Path) -> None:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offences: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                offences += [
                    f"{path}:{node.lineno} imports {alias.name}"
                    for alias in node.names
                    if _root(alias.name) in FORBIDDEN_IMPORTS or alias.name in FORBIDDEN_IMPORTS
                ]
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (
                    _root(node.module) in FORBIDDEN_IMPORTS or node.module in FORBIDDEN_IMPORTS
                )
            ):
                offences.append(f"{path}:{node.lineno} imports from {node.module}")
        assert offences == []

    def test_no_forbidden_deserialisation_call(self, path: Path) -> None:
        """`pickle.loads(...)` and `yaml.load(...)`, however the module arrived."""
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offences = [
            f"{path}:{node.lineno} calls {node.func.value.id}.{node.func.attr}()"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in FORBIDDEN_ATTRIBUTES
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in FORBIDDEN_ATTRIBUTE_OWNERS
        ]
        assert offences == []

    def test_no_dynamic_import(self, path: Path) -> None:
        """`importlib.import_module(<anything derived from a result>)` is the
        forbidden shape; the rule refuses the function outright because deciding
        "derived from a result" statically is not something a test can do."""
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offences = [
            f"{path}:{node.lineno}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"import_module", "load_module", "exec_module"}
        ]
        assert offences == []


def _root(module: str) -> str:
    return module.split(".", 1)[0]


class TestTheRuleItselfWorks:
    """A static check nobody has seen fail is a static check nobody can trust.

    Each case plants the construct in a temporary module and asserts the rule
    catches it — the same discipline the SR-SC gates use.
    """

    @pytest.mark.parametrize(
        "source",
        [
            "eval('1+1')",
            "exec('x = 1')",
            "compile('x', '<s>', 'eval')",
            "__import__('os')",
        ],
    )
    def test_a_planted_forbidden_call_is_caught(self, tmp_path: Path, source: str) -> None:
        planted = tmp_path / "planted.py"
        planted.write_text(source)
        tree = ast.parse(planted.read_text())
        found = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in FORBIDDEN_CALLS
        ]
        assert found, f"the rule missed {source!r}"

    @pytest.mark.parametrize(
        "source",
        [
            "import pickle",
            "import yaml",
            "from pickle import loads",
            "import xml.etree.ElementTree",
            "from bs4 import BeautifulSoup",
            "import PIL.Image",
        ],
    )
    def test_a_planted_forbidden_import_is_caught(self, tmp_path: Path, source: str) -> None:
        tree = ast.parse(source)
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found |= any(
                    _root(alias.name) in FORBIDDEN_IMPORTS or alias.name in FORBIDDEN_IMPORTS
                    for alias in node.names
                )
            elif isinstance(node, ast.ImportFrom) and node.module:
                found |= (
                    _root(node.module) in FORBIDDEN_IMPORTS or node.module in FORBIDDEN_IMPORTS
                )
        assert found, f"the rule missed {source!r}"

    def test_the_word_eval_in_a_comment_is_not_a_finding(self, tmp_path: Path) -> None:
        """The reason this is an AST rule and not a grep. This codebase explains
        its decisions in prose, and a grep would fire on the explanation of why
        there is no eval."""
        source = "# We never call eval() on result content.\nx = 1\n"
        tree = ast.parse(source)
        found = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in FORBIDDEN_CALLS
        ]
        assert found == []


class TestJsonIsTheOnlyDecoder:
    def test_the_contract_module_decodes_with_json_and_nothing_else(self) -> None:
        """SR-SUP-09 positively: there is exactly one place bytes become objects."""
        source = Path("src/ilip/detonation/contract.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        decoders = {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "json"
        }
        assert decoders <= {"loads", "dumps"}
