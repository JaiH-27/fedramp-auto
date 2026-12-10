"""
fedramp_auto.ci.changed_lines
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Which lines a pull request added or modified, read from a unified diff
(``git diff base...head``).

Check-run annotations may only point at lines that exist on the head side
of the change, so only new-side line numbers are recorded:

  - added and modified lines are recorded ("+" lines);
  - context lines are skipped but still advance the line counter;
  - removed lines ("-") don't exist on the head side and are ignored;
  - deleted files ("+++ /dev/null") record nothing.

Paths are repository-relative, with git's ``b/`` prefix removed and
C-style quoting (used for unusual file names) undone.
"""

from __future__ import annotations

import re

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_ESCAPES = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "a": "\a", "b": "\b",
            "f": "\f", "r": "\r", "v": "\v"}


def _unquote(path: str) -> str:
    """Undo git's C-style quoting of a path ("a\\tb", "caf\\303\\251")."""
    if not (len(path) >= 2 and path.startswith('"') and path.endswith('"')):
        return path
    body, raw, i = path[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            octal = body[i + 1:i + 4]
            if len(octal) == 3 and all(c in "01234567" for c in octal):
                raw.append(int(octal, 8))
                i += 4
                continue
            raw.extend(_ESCAPES.get(nxt, nxt).encode())
            i += 2
            continue
        raw.extend(ch.encode())
        i += 1
    return raw.decode("utf-8", errors="replace")


def _new_path(header: str) -> str | None:
    """Path from a '+++ ' header, or None for a deleted file."""
    path = _unquote(header[4:].rstrip("\n").split("\t", 1)[0])
    if path == "/dev/null":
        return None
    return path[2:] if path.startswith("b/") else path


def parse_changed_lines(diff_text: str) -> dict[str, set[int]]:
    """Map each changed file to the set of 1-based head-side lines it added or modified."""
    changed: dict[str, set[int]] = {}
    path: str | None = None
    line = 0
    old_left = new_left = 0  # lines still expected in the current hunk

    for raw in diff_text.splitlines():
        if old_left > 0 or new_left > 0:
            if raw.startswith("+"):
                if path is not None:
                    changed.setdefault(path, set()).add(line)
                line += 1
                new_left -= 1
            elif raw.startswith("-"):
                old_left -= 1
            elif raw.startswith("\\"):
                pass  # "\ No newline at end of file"
            else:  # context line (" " or an empty line)
                line += 1
                old_left -= 1
                new_left -= 1
            continue

        if raw.startswith("diff --git "):
            path = None
        elif raw.startswith("+++ "):
            path = _new_path(raw)
        else:
            m = _HUNK.match(raw)
            if m:
                old_left = int(m.group(1) or 1)
                line = int(m.group(2))
                new_left = int(m.group(3) or 1)

    return changed
