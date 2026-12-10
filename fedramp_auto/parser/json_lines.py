"""
fedramp_auto.parser.json_lines
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Line numbers for JSON documents.

The standard library's ``json`` module discards positions, so the ARM and
CloudFormation parsers can't tell where a resource was written.  ``locate``
walks the same text a second time and returns a tree of ``JsonPos`` nodes
that mirrors the document's objects and arrays:

  - an object member's line is the line of its *key*
    (``"AuditBucket": {`` → the line a reviewer would point at);
  - an array element's line is where the element itself starts;
  - every node's ``end_line`` is where its value ends (the closing bracket
    of an object or array).

Only positions are recorded; values still come from ``json.loads``.  The
walker accepts exactly the JSON that ``json.loads`` does for valid input,
and any problem makes ``locate`` return ``None`` so callers simply leave
``source_line`` unset instead of failing the scan.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from json.decoder import scanstring

_WS = re.compile(r"[ \t\n\r]*")
_SCALAR = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][-+]?\d+)?|true|false|null|NaN|-?Infinity")


@dataclass
class JsonPos:
    line: int  # 1-based
    end_line: int = 0  # 1-based line where the value ends (its closing bracket)
    members: dict[str, JsonPos] = field(default_factory=dict)  # object children
    items: list[JsonPos] = field(default_factory=list)          # array children

    def member(self, key: str) -> JsonPos | None:
        return self.members.get(key)

    def item(self, index: int) -> JsonPos | None:
        return self.items[index] if 0 <= index < len(self.items) else None


class _Walker:
    def __init__(self, text: str) -> None:
        self.text = text
        self.newlines = [i for i, ch in enumerate(text) if ch == "\n"]

    def line(self, offset: int) -> int:
        return bisect.bisect_left(self.newlines, offset) + 1

    def skip(self, i: int) -> int:
        return _WS.match(self.text, i).end()

    def value(self, i: int) -> tuple[JsonPos, int]:
        i = self.skip(i)
        ch = self.text[i]
        node = JsonPos(self.line(i))

        if ch == "{":
            i = self.skip(i + 1)
            if self.text[i] == "}":
                node.end_line = self.line(i)
                return node, i + 1
            while True:
                if self.text[i] != '"':
                    raise ValueError(f"expected key at offset {i}")
                key_line = self.line(i)
                key, i = scanstring(self.text, i + 1)
                i = self.skip(i)
                if self.text[i] != ":":
                    raise ValueError(f"expected ':' at offset {i}")
                child, i = self.value(i + 1)
                child.line = key_line
                node.members[key] = child  # last duplicate wins, like json.loads
                i = self.skip(i)
                if self.text[i] == ",":
                    i = self.skip(i + 1)
                    continue
                if self.text[i] == "}":
                    node.end_line = self.line(i)
                    return node, i + 1
                raise ValueError(f"expected ',' or '}}' at offset {i}")

        if ch == "[":
            i = self.skip(i + 1)
            if self.text[i] == "]":
                node.end_line = self.line(i)
                return node, i + 1
            while True:
                child, i = self.value(i)
                node.items.append(child)
                i = self.skip(i)
                if self.text[i] == ",":
                    i += 1
                    continue
                if self.text[i] == "]":
                    node.end_line = self.line(i)
                    return node, i + 1
                raise ValueError(f"expected ',' or ']' at offset {i}")

        if ch == '"':
            _, end = scanstring(self.text, i + 1)
            node.end_line = self.line(end - 1)
            return node, end

        m = _SCALAR.match(self.text, i)
        if not m or m.end() == i:
            raise ValueError(f"unexpected character at offset {i}")
        node.end_line = self.line(m.end() - 1)
        return node, m.end()


def locate(text: str) -> JsonPos | None:
    """Return the position tree for *text*, or None if it can't be walked."""
    walker = _Walker(text)
    try:
        node, end = walker.value(0)
    except (ValueError, IndexError, RecursionError):
        return None
    if walker.skip(end) != len(text):
        return None  # trailing text: not a single JSON document
    return node
