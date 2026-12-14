"""CLI help text must be plain ASCII.

On a legacy Windows console (cp1252 and similar) the CLI reconfigures stdout
with errors="replace", so any non-ASCII character in help text shows up as a
replacement character instead of crashing. Keep help text ASCII so it reads
correctly everywhere.
"""

from __future__ import annotations

import ast
from pathlib import Path

import fedramp_auto.cli.main as cli_main

SOURCE = Path(cli_main.__file__)


def _user_visible_strings() -> list[tuple[int, str]]:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "help":
            for const in ast.walk(node.value):
                if isinstance(const, ast.Constant) and isinstance(const.value, str):
                    found.append((const.lineno, const.value))
        if isinstance(node, ast.FunctionDef):
            doc = ast.get_docstring(node)
            if doc:
                found.append((node.lineno, doc))
    return found


def test_help_text_and_command_docstrings_are_ascii() -> None:
    offenders = [(line, text) for line, text in _user_visible_strings() if not text.isascii()]
    assert not offenders, f"non-ASCII help text in {SOURCE.name}: {offenders}"


def test_app_help_does_not_claim_to_be_a_compliance_engine() -> None:
    help_text = cli_main.app.info.help or ""
    assert "not a compliance assessment" in help_text
    assert "compliance engine" not in help_text
