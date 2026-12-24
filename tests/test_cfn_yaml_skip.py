"""Scans include CloudFormation YAML templates and report the ones they skip (#39)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from typer.testing import CliRunner

from fedramp_auto.cli.main import app
from fedramp_auto.parser.cloudformation import find_yaml_templates, looks_like_yaml_template

VERSIONED = """AWSTemplateFormatVersion: "2010-09-09"
Description: bucket
Resources:
  Bucket:
    Type: AWS::S3::Bucket
"""

UNVERSIONED = """Resources:
  Queue:
    Type: 'AWS::SQS::Queue'
    Properties:
      QueueName: !Sub "${AWS::StackName}-q"
"""

WORKFLOW = """name: CI
on: push
jobs:
  test:
    runs-on: ubuntu-latest
"""

NESTED_RESOURCES = """spec:
  Resources:
    thing:
      Type: AWS::S3::Bucket
"""

K8S_RESOURCES = """Resources:
  limits:
    Type: cpu
"""


def test_detects_versioned_and_unversioned_templates():
    assert looks_like_yaml_template(VERSIONED)
    assert looks_like_yaml_template(UNVERSIONED)


def test_ignores_yaml_that_is_not_cloudformation():
    assert not looks_like_yaml_template(WORKFLOW)
    assert not looks_like_yaml_template(NESTED_RESOURCES)
    assert not looks_like_yaml_template(K8S_RESOURCES)


def _tree(root: Path) -> Path:
    (root / "stacks").mkdir(parents=True)
    (root / "stacks" / "bucket.yaml").write_text(VERSIONED, encoding="utf-8")
    (root / "stacks" / "queue.YML").write_text(UNVERSIONED, encoding="utf-8")
    (root / ".github").mkdir()
    (root / ".github" / "ci.yml").write_text(WORKFLOW, encoding="utf-8")
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "node_modules" / "pkg" / "t.yaml").write_text(VERSIONED, encoding="utf-8")
    return root


def test_finds_templates_but_skips_node_modules_and_other_yaml(tmp_path):
    found = find_yaml_templates(_tree(tmp_path / "infra"))
    assert sorted(p.name for p in found) == ["bucket.yaml", "queue.YML"]


def test_scan_parses_yaml_templates(tmp_path):
    infra = _tree(tmp_path / "infra")
    result = CliRunner().invoke(app, ["scan", str(infra), "--no-llm", "-o", str(tmp_path / "out")])
    assert result.exit_code in (0, 2), result.output
    assert "Skipped" not in result.output
    data = json.loads((tmp_path / "out" / "scan_result.json").read_text())
    assert data["skipped_yaml_templates"] == 0
    found = {Path(r["source_file"]).name: r for r in data["resources"]}
    assert set(found) == {"bucket.yaml", "queue.YML"}
    assert found["bucket.yaml"]["source_line"] == 4


def test_scan_warns_about_yaml_templates_it_cannot_parse(tmp_path):
    infra = _tree(tmp_path / "infra")
    (infra / "stacks" / "broken.yaml").write_text(
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: [oops\n",
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["scan", str(infra), "--no-llm", "-o", str(tmp_path / "out")])
    assert result.exit_code in (0, 2), result.output
    output = " ".join(result.output.split())  # Rich wraps long lines
    assert "Skipped 1 CloudFormation YAML template(s)" in output
    assert "coverage is partial" in output
    data = json.loads((tmp_path / "out" / "scan_result.json").read_text())
    assert data["skipped_yaml_templates"] == 1


def test_terraform_only_scan_does_not_look_for_yaml(tmp_path):
    infra = _tree(tmp_path / "infra")
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["scan", str(infra), "--no-llm", "--format", "terraform", "-o", str(out)]
    )
    assert "CloudFormation YAML" not in result.output
    assert json.loads((out / "scan_result.json").read_text())["skipped_yaml_templates"] == 0
