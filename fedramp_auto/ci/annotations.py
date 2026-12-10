"""
fedramp_auto.ci.annotations
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Builds GitHub check-run annotations from a ``scan_result.json`` and the lines
a pull request changed (see ``ci.changed_lines``). Pure functions: nothing
here calls the GitHub API.

Rules agreed for #11:

  - Only resources the PR touched are annotated: a resource is touched when a
    changed head-side line falls inside its inclusive
    ``[source_line, source_end_line]`` span in the same file.
  - The annotation is anchored to the first changed line inside the span, so
    it always points at a line that exists in the PR's diff.
  - When spans nest (an ARM child inside its parent), a changed line belongs
    only to the innermost resource, so one edit gives one annotation.
  - Resources with an unknown span (``null`` lines) are skipped.
  - Level is always ``notice`` and the wording says the resource *maps to*
    controls as evidence. It is never a pass/fail or compliance result; gaps
    stay in the PR summary comment.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any

MAX_CONTROLS_IN_TITLE = 6


def _repo_path(source_file: str, repo_root: str | Path | None) -> str:
    """Repository-relative POSIX path for a scanned file."""
    path = Path(source_file)
    if repo_root is not None and path.is_absolute():
        try:
            path = path.relative_to(Path(repo_root).resolve())
        except ValueError:
            pass
    text = PurePosixPath(*path.parts).as_posix() if path.parts else ""
    return text[2:] if text.startswith("./") else text


def _span(resource: dict[str, Any]) -> tuple[int, int] | None:
    start, end = resource.get("source_line"), resource.get("source_end_line")
    if not (isinstance(start, int) and isinstance(end, int)) or start < 1 or end < start:
        return None
    return start, end


def _message(resource: dict[str, Any]) -> tuple[str, str]:
    controls = resource.get("controls") or []
    ids = sorted({c["control_id"] for c in controls if c.get("control_id")})
    shown = ", ".join(ids[:MAX_CONTROLS_IN_TITLE])
    if len(ids) > MAX_CONTROLS_IN_TITLE:
        shown += f" (+{len(ids) - MAX_CONTROLS_IN_TITLE} more)"
    title = f"{resource.get('identifier', 'resource')} maps to {shown}"
    lines = [
        f"This change touches {resource.get('identifier', 'a resource')}, which contributes "
        "evidence for the NIST 800-53 controls below. This is a mapping, not a "
        "pass/fail or compliance result.",
        "",
    ]
    for control in sorted(controls, key=lambda c: c.get("control_id", "")):
        rationale = (control.get("rationale") or "").strip()
        lines.append(f"- {control.get('control_id')}: {rationale}" if rationale
                     else f"- {control.get('control_id')}")
    return title, "\n".join(lines)


def build_annotations(
    scan_result: dict[str, Any],
    changed: dict[str, set[int]],
    repo_root: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Annotations (Checks API shape) for the changed resources in *scan_result*."""
    by_file: dict[str, list[tuple[tuple[int, int], dict[str, Any]]]] = {}
    for resource in scan_result.get("resources", []):
        span = _span(resource)
        if span is None or not resource.get("controls") or not resource.get("source_file"):
            continue
        by_file.setdefault(_repo_path(resource["source_file"], repo_root), []).append(
            (span, resource))

    annotations: list[dict[str, Any]] = []
    for path, resources in sorted(by_file.items()):
        lines = changed.get(path)
        if not lines:
            continue
        anchors: dict[int, int] = {}  # resource index -> first changed line it owns
        for line in sorted(lines):
            owners = [i for i, ((start, end), _) in enumerate(resources) if start <= line <= end]
            if not owners:
                continue
            innermost = min(owners, key=lambda i: (resources[i][0][1] - resources[i][0][0],
                                                   -resources[i][0][0]))
            anchors.setdefault(innermost, line)
        for index, line in sorted(anchors.items(), key=lambda item: item[1]):
            title, message = _message(resources[index][1])
            annotations.append({
                "path": path,
                "start_line": line,
                "end_line": line,
                "annotation_level": "notice",
                "title": title,
                "message": message,
            })
    return annotations

