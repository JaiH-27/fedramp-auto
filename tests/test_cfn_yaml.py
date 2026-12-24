"""CloudFormation YAML templates are parsed like JSON ones (#39)."""

import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))

from fedramp_auto.parser import cfn_yaml, cloudformation

TEMPLATE = """\
AWSTemplateFormatVersion: 2010-09-09
Parameters:
  LogBucketName:
    Type: String
    Default: audit-logs
  DbPassword:
    Type: String
    NoEcho: true
    Default: hunter2
Resources:
  AuditBucket:
    Type: AWS::S3::Bucket
    DeletionPolicy: Retain
    Properties:
      BucketName: !Ref LogBucketName
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: aws:kms
      Tags: [{Key: owner, Value: !Sub "${AWS::StackName}-audit"}]

  # The database
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      StorageEncrypted: true
      MasterUserPassword: !Ref DbPassword
      Endpoint: !GetAtt Cluster.Endpoint.Address
      Subnets: !Split [",", !ImportValue SubnetList]
      Note: |
        first line
        second line

Outputs:
  BucketArn:
    Value: !GetAtt AuditBucket.Arn
"""


def _by_name(resources):
    return {r.resource_name: r for r in resources}


def test_short_form_tags_expand_to_long_form():
    doc, _ = cfn_yaml.load(TEMPLATE)
    db = doc["Resources"]["Db"]["Properties"]
    assert db["Endpoint"] == {"Fn::GetAtt": ["Cluster", "Endpoint.Address"]}
    assert db["Subnets"] == {"Fn::Split": [",", {"Fn::ImportValue": "SubnetList"}]}
    tags = doc["Resources"]["AuditBucket"]["Properties"]["Tags"]
    assert tags == [{"Key": "owner", "Value": {"Fn::Sub": "${AWS::StackName}-audit"}}]
    assert doc["Outputs"]["BucketArn"]["Value"] == {"Fn::GetAtt": ["AuditBucket", "Arn"]}


def test_condition_and_ref_keep_their_names():
    doc, _ = cfn_yaml.load("a: !Ref X\nb: !Condition IsProd\nc: !If [IsProd, 1, 2]\n")
    assert doc == {
        "a": {"Ref": "X"},
        "b": {"Condition": "IsProd"},
        "c": {"Fn::If": ["IsProd", 1, 2]},
    }


def test_unquoted_dates_stay_strings():
    doc, _ = cfn_yaml.load(TEMPLATE)
    assert doc["AWSTemplateFormatVersion"] == "2010-09-09"


def test_python_object_tags_are_rejected():
    with pytest.raises(yaml.YAMLError):
        cfn_yaml.load('x: !!python/object/apply:os.system ["echo hi"]\n')


def test_resource_lines_skip_trailing_blanks_and_comments():
    _, pos = cfn_yaml.load(TEMPLATE)
    resources = pos.member("Resources")
    bucket, db = resources.member("AuditBucket"), resources.member("Db")
    assert (bucket.line, bucket.end_line) == (11, 20)
    assert (db.line, db.end_line) == (23, 32)


def test_parse_file_resolves_refs_but_not_noecho(tmp_path):
    path = tmp_path / "stack.yaml"
    path.write_text(TEMPLATE, encoding="utf-8")
    result = cloudformation.parse_file(path)

    assert result.errors == []
    found = _by_name(result.resources)
    assert set(found) == {"AuditBucket", "Db"}

    bucket = found["AuditBucket"]
    assert bucket.resource_type == "AWS::S3::Bucket"
    assert bucket.attributes["BucketName"] == "audit-logs"
    assert bucket.attributes["DeletionPolicy"] == "Retain"
    assert (bucket.source_line, bucket.source_end_line) == (11, 20)

    assert "hunter2" not in str(found["Db"].attributes)


def test_yaml_and_json_versions_give_the_same_attributes(tmp_path):
    import json

    doc, _ = cfn_yaml.load(TEMPLATE)
    (tmp_path / "a.yaml").write_text(TEMPLATE, encoding="utf-8")
    (tmp_path / "b.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")

    from_yaml = _by_name(cloudformation.parse_file(tmp_path / "a.yaml").resources)
    from_json = _by_name(cloudformation.parse_file(tmp_path / "b.json").resources)
    assert {k: v.attributes for k, v in from_yaml.items()} == {
        k: v.attributes for k, v in from_json.items()
    }


def test_directory_scan_reports_broken_yaml_templates(tmp_path):
    (tmp_path / "good.yml").write_text(TEMPLATE, encoding="utf-8")
    (tmp_path / "broken.yaml").write_text(
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: [unclosed\n",
        encoding="utf-8",
    )
    (tmp_path / "workflow.yml").write_text("on: push\njobs: {}\n", encoding="utf-8")

    result = cloudformation.parse_directory(tmp_path)
    assert len(result.resources) == 2
    assert [Path(p).name for p in result.skipped_files] == ["broken.yaml"]
    assert len(result.errors) == 1 and "broken.yaml" in result.errors[0]


def test_yaml_that_only_mentions_resources_is_ignored(tmp_path):
    (tmp_path / "k8s.yaml").write_text("Resources:\n  limits:\n    Type: cpu\n", encoding="utf-8")
    result = cloudformation.parse_directory(tmp_path)
    assert result.resources == [] and result.errors == [] and result.skipped_files == []


def test_unversioned_template_with_only_custom_resources_is_parsed(tmp_path):
    (tmp_path / "custom.yaml").write_text(
        "Resources:\n  Seeder:\n    Type: Custom::DbSeeder\n"
        "    Properties:\n      ServiceToken: !GetAtt SeedFn.Arn\n",
        encoding="utf-8",
    )
    result = cloudformation.parse_directory(tmp_path)
    assert [r.resource_type for r in result.resources] == ["Custom::DbSeeder"]
    assert result.resources[0].attributes["ServiceToken"] == {"Fn::GetAtt": ["SeedFn", "Arn"]}


NON_SCALAR_KEY = "Resources:\n  R:\n    Type: AWS::S3::Bucket\n    ? [a, b]\n    : x\n"


def test_templates_with_non_scalar_keys_fail_to_load():
    # CloudFormation allows only string keys; such a file is reported as skipped
    with pytest.raises(yaml.YAMLError):
        cfn_yaml.load(NON_SCALAR_KEY)


def test_non_scalar_keys_still_count_towards_the_end_line():
    node = yaml.compose(NON_SCALAR_KEY, Loader=yaml.SafeLoader)
    pos = cfn_yaml._position(node, 1, NON_SCALAR_KEY.splitlines())
    assert pos.member("Resources").member("R").end_line == 5
