"""The committed label review sheet must match its generator."""

from scripts.label_review_sheet import SHEET_PATH, build_sheet
from tests.accuracy.evaluate import load_cases


def test_label_review_sheet_is_current() -> None:
    assert SHEET_PATH.read_text(encoding="utf-8") == build_sheet(load_cases()), (
        "docs/label-review.md is stale: run poetry run python scripts/label_review_sheet.py"
    )


def test_sheet_lists_every_case_once() -> None:
    sheet = build_sheet(load_cases())
    for case in load_cases():
        assert sheet.count(f"| `{case['id']}` |") == 1
