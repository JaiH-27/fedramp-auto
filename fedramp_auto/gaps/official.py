"""
fedramp_auto.gaps.official
~~~~~~~~~~~~~~~~~~~~~~~~~~
FedRAMP's published Key Security Indicators, and what a scan can say about them.

``official_ksis.json`` is generated from FedRAMP's machine-readable rules by
``scripts/update_official_ksis.py``.

This module reports evidence, never a verdict.  Most official KSIs describe
processes (reviews, training, incident follow-up) that infrastructure code cannot
show, and each maps to many controls.  Seeing some of those controls in IaC means
there is something to show an assessor; it does not mean the KSI is met.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from functools import cache
from pathlib import Path
from typing import Any

_CATALOGUE = Path(__file__).parent / "official_ksis.json"


@cache
def load_catalogue() -> dict[str, Any]:
    return json.loads(_CATALOGUE.read_text(encoding="utf-8"))


def assess_evidence(control_ids: Iterable[str]) -> dict[str, Any]:
    """Which of each official KSI's mapped controls appear in *control_ids*."""
    found = {c.upper() for c in control_ids}
    catalogue = load_catalogue()
    themes = [
        {
            "id": theme["id"],
            "name": theme["name"],
            "indicators": [
                {
                    **indicator,
                    "controls_found": [c for c in indicator["controls"] if c in found],
                }
                for indicator in theme["indicators"]
            ],
        }
        for theme in catalogue["themes"]
    ]
    indicators = [i for theme in themes for i in theme["indicators"]]
    return {
        "version": catalogue["version"],
        "total": len(indicators),
        "with_evidence": sum(1 for i in indicators if i["controls_found"]),
        "themes": themes,
    }
