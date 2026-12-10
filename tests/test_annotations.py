"""Tests for fedramp_auto.ci.annotations"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from fedramp_auto.ci.annotations import build_annotations


def _res(ident, file, start, end, *controls):
    return {
        "identifier": ident, "source_file": file,
        "source_line": start, "source_end_line": end,
        "controls": [{"control_id": c, "rationale": f"why {c}", "source": "static"}
                     for c in controls],
    }


SCAN = {"resources": [
    _res("aws_s3_bucket.logs", "infra/main.tf", 4, 12, "AU-9", "SC-28"),
    _res("aws_kms_key.k", "infra/main.tf", 14, 20, "SC-12"),
    _res("aws_iam_role.r", "infra/iam.tf", 1, 9, "AC-2"),
]}


def test_anchors_on_first_changed_line_inside_the_resource():
    notes = build_annotations(SCAN, {"infra/main.tf": {9, 7}})
    assert len(notes) == 1
    note = notes[0]
    assert (note["path"], note["start_line"], note["end_line"]) == ("infra/main.tf", 7, 7)
    assert note["annotation_level"] == "notice"
    assert note["title"] == "aws_s3_bucket.logs maps to AU-9, SC-28"
    assert "not a pass/fail or compliance result" in note["message"]
    assert "- SC-28: why SC-28" in note["message"]


def test_untouched_resources_and_lines_between_resources_are_skipped():
    assert build_annotations(SCAN, {"infra/main.tf": {13}, "other.tf": {1}}) == []


def test_one_annotation_per_touched_resource_in_line_order():
    notes = build_annotations(SCAN, {"infra/main.tf": {16, 5}, "infra/iam.tf": {2}})
    assert [(n["path"], n["start_line"]) for n in notes] == [
        ("infra/iam.tf", 2), ("infra/main.tf", 5), ("infra/main.tf", 16)]


def test_nested_child_owns_its_lines_parent_owns_the_rest():
    scan = {"resources": [
        _res("parent", "azuredeploy.json", 26, 51, "SC-28"),
        _res("child", "azuredeploy.json", 40, 49, "CP-9"),
    ]}
    only_child = build_annotations(scan, {"azuredeploy.json": {42}})
    assert [n["title"].split()[0] for n in only_child] == ["child"]
    both = build_annotations(scan, {"azuredeploy.json": {42, 30}})
    assert [(n["title"].split()[0], n["start_line"]) for n in both] == [
        ("parent", 30), ("child", 42)]


def test_unknown_spans_and_unmapped_resources_are_skipped():
    scan = {"resources": [
        _res("no_lines", "a.tf", None, None, "AC-2"),
        _res("no_end", "a.tf", 3, None, "AC-2"),
        _res("backwards", "a.tf", 9, 3, "AC-2"),
        _res("no_controls", "a.tf", 1, 20),
    ]}
    assert build_annotations(scan, {"a.tf": set(range(1, 21))}) == []


def test_absolute_source_paths_are_made_repo_relative(tmp_path):
    scan = {"resources": [_res("x", str(tmp_path / "infra" / "main.tf"), 1, 5, "AC-2")]}
    notes = build_annotations(scan, {"infra/main.tf": {3}}, repo_root=tmp_path)
    assert [n["path"] for n in notes] == ["infra/main.tf"]


def test_relative_and_windows_style_paths_match_diff_paths():
    scan = {"resources": [_res("x", "./infra\\main.tf" if sys.platform == "win32"
                                    else "./infra/main.tf", 1, 5, "AC-2")]}
    assert [n["path"] for n in build_annotations(scan, {"infra/main.tf": {1}})] == ["infra/main.tf"]


def test_long_control_lists_are_shortened_in_the_title():
    scan = {"resources": [_res("x", "a.tf", 1, 2, *[f"AC-{i}" for i in range(1, 10)])]}
    title = build_annotations(scan, {"a.tf": {1}})[0]["title"]
    assert title.endswith("(+3 more)")
