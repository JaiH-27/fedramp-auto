"""Evaluate static control mappings against reviewed or provisional cases."""

from __future__ import annotations

import json
import argparse
from collections import Counter
from pathlib import Path
from typing import Any

from fedramp_auto.mapper.control_mapper import ControlMapper
from fedramp_auto.parser.terraform import ParsedResource

CASES_PATH = Path(__file__).with_name("cases.json")


def load_cases(path: Path = CASES_PATH) -> list[dict[str, Any]]:
    cases = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cases, list):
        raise ValueError("accuracy cases must be a JSON array")
    seen: set[str] = set()
    for case in cases:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str):
            raise ValueError("each accuracy case must have a string id")
        if case["id"] in seen:
            raise ValueError(f"duplicate accuracy case id: {case['id']}")
        seen.add(case["id"])
        if case.get("review_status") not in {"provisional", "reviewed"}:
            raise ValueError(f"{case['id']}: review_status must be provisional or reviewed")
        if case["review_status"] == "reviewed" and not (
            case.get("reviewed_by") and case.get("reviewed_on")
        ):
            raise ValueError(f"{case['id']}: reviewed labels require reviewer and date")
        if not isinstance(case.get("expected_controls"), list):
            raise ValueError(f"{case['id']}: expected_controls must be a list")
    return cases


def evaluate(cases: list[dict[str, Any]], *, llm_model: str | None = None) -> dict[str, Any]:
    """Score the static mapper, or an explicitly selected LLM on reviewed cases."""
    if llm_model is not None and not any(c["review_status"] == "reviewed" for c in cases):
        raise ValueError("LLM evaluation requires at least one human-reviewed case")

    mapper = ControlMapper(llm_fallback=False) if llm_model is None else None
    if llm_model is not None:
        from fedramp_auto.mapper.control_mapper import _build_llm_prompt, _call_llm

    counts: Counter[str] = Counter()
    mismatches: list[str] = []
    for case in cases:
        if llm_model is not None and case["review_status"] != "reviewed":
            continue
        resource = ParsedResource(
            resource_type=case["resource_type"],
            resource_name=case["id"],
            attributes=case["attributes"],
            source_file="<accuracy-fixture>",
        )
        if llm_model is None:
            assert mapper is not None
            predicted = set(mapper.map_resource(resource).control_ids)
        else:
            llm_controls = _call_llm(
                _build_llm_prompt(resource), llm_model, "http://localhost:11434", 120
            )
            predicted = {control.control_id for control in llm_controls}
        expected = set(case["expected_controls"])
        if predicted != expected:
            mismatches.append(case["id"])
        if case["review_status"] == "reviewed":
            counts["tp"] += len(predicted & expected)
            counts["fp"] += len(predicted - expected)
            counts["fn"] += len(expected - predicted)

    denominator_precision = counts["tp"] + counts["fp"]
    denominator_recall = counts["tp"] + counts["fn"]
    return {
        "case_count": len(cases),
        "reviewed_case_count": sum(c["review_status"] == "reviewed" for c in cases),
        "provisional_case_count": sum(c["review_status"] == "provisional" for c in cases),
        "mismatches": mismatches,
        "tp": counts["tp"],
        "fp": counts["fp"],
        "fn": counts["fn"],
        "precision": counts["tp"] / denominator_precision if denominator_precision else None,
        "recall": counts["tp"] / denominator_recall if denominator_recall else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--llm-model",
        help="explicit Ollama model name for optional evaluation; requires reviewed labels",
    )
    args = parser.parse_args()
    result = evaluate(load_cases(), llm_model=args.llm_model)
    print(f"Cases: {result['case_count']} ({result['reviewed_case_count']} reviewed, "
          f"{result['provisional_case_count']} provisional)")
    if result["reviewed_case_count"]:
        print(f"Reviewed control labels: TP={result['tp']} FP={result['fp']} FN={result['fn']}; "
              f"micro precision={result['precision']:.3f}, recall={result['recall']:.3f}")
    elif args.llm_model is not None:
        print("No reviewed labels to score.")
    else:
        print("Gold precision/recall unavailable: no labels have been human-reviewed.")
        print("Exact provisional snapshot mismatches: "
              f"{len(result['mismatches'])}/{result['case_count']}; this is not an accuracy score.")
    if result["mismatches"]:
        print("Mismatched cases: " + ", ".join(result["mismatches"]))


if __name__ == "__main__":
    main()
