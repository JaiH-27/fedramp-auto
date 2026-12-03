"""
Regenerate fedramp_auto/gaps/official_ksis.json from FedRAMP's machine-readable rules.

Download fedramp-consolidated-rules.json from https://github.com/FedRAMP/rules, then:

    python scripts/update_official_ksis.py path/to/fedramp-consolidated-rules.json

Only the KSI section is kept.  Control IDs are converted from FedRAMP's form
(``ac-2.1``) to the form the rest of this project uses (``AC-2(1)``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

OUTPUT = Path(__file__).parent.parent / "fedramp_auto" / "gaps" / "official_ksis.json"
OPTIONAL_PREFIX = "**Optional:**"


def normalise_control(control: str) -> str:
    base, _, enhancement = control.upper().partition(".")
    return f"{base}({enhancement})" if enhancement else base


def _indicator(ksi_id: str, source: dict[str, Any]) -> dict[str, Any]:
    variants = source.get("varies_by_class", {})
    # Where a KSI varies by class, the class that makes it mandatory has the plain wording
    statements = [v["statement"] for v in variants.values()]
    required = [s for s in statements if not s.startswith(OPTIONAL_PREFIX)]
    return {
        "ksi_id": ksi_id,
        "name": source["name"],
        "statement": source.get("statement") or (required or statements)[0],
        "optional_for_classes": sorted(
            name for name, v in variants.items() if v["statement"].startswith(OPTIONAL_PREFIX)
        ),
        "controls": [normalise_control(c) for c in source.get("controls", [])],
    }


def build_catalogue(rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "source": "https://github.com/FedRAMP/rules",
        "title": rules["info"]["title"],
        "version": rules["info"]["version"],
        "themes": [
            {
                "id": theme["id"],
                "name": theme["name"],
                "indicators": [_indicator(k, v) for k, v in theme["indicators"].items()],
            }
            for theme in rules["KSI"].values()
        ],
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 1
    rules = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    catalogue = build_catalogue(rules)
    OUTPUT.write_text(json.dumps(catalogue, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    count = sum(len(t["indicators"]) for t in catalogue["themes"])
    print(f"Wrote {count} KSIs from version {catalogue['version']} to {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
