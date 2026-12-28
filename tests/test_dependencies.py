"""Tests for the dependencies that `pyproject.toml` lists."""

import ast
import re
import sys
import tomllib
from importlib.metadata import packages_distributions
from pathlib import Path

ROOT = Path(__file__).parents[1]


def normalize(name: str) -> str:
    """Write a distribution name in the form of PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def imported_modules() -> set[str]:
    """Find the top-level modules that `src/fastgate` imports from other packages."""
    modules: set[str] = set()
    for path in (ROOT / "src" / "fastgate").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                modules.update(alias.name.partition(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules.add(node.module.partition(".")[0])
    return modules - sys.stdlib_module_names - {"fastgate"}


def declared_dependencies() -> set[str]:
    """Read the names of the dependencies in `pyproject.toml`."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    return {
        normalize(re.split(r"[^A-Za-z0-9._-]", requirement, maxsplit=1)[0])
        for requirement in project["dependencies"]
    }


def test_each_imported_package_is_a_dependency() -> None:
    """A package that comes only through another one can be too old for fastgate."""
    distributions = packages_distributions()
    imported = {normalize(name) for module in imported_modules() for name in distributions[module]}

    assert imported - declared_dependencies() == set()
