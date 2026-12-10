"""Regression snapshots for representative static control mappings."""

from tests.accuracy.evaluate import evaluate, load_cases


def test_static_mapper_matches_each_provisional_snapshot():
    results = evaluate(load_cases())
    assert results["mismatches"] == []


def test_provisional_labels_do_not_produce_accuracy_metrics():
    results = evaluate(load_cases())
    assert results["reviewed_case_count"] == 0
    assert results["precision"] is None
    assert results["recall"] is None


def test_reviewed_labels_require_reviewer_and_date(tmp_path):
    path = tmp_path / "cases.json"
    path.write_text(
        '[{"id":"one","review_status":"reviewed","expected_controls":[]}]',
        encoding="utf-8",
    )
    try:
        load_cases(path)
    except ValueError as exc:
        assert "reviewer and date" in str(exc)
    else:
        raise AssertionError("reviewed labels without provenance should be rejected")
