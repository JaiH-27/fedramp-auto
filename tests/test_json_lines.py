"""Tests for fedramp_auto.parser.json_lines"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest

from fedramp_auto.parser.json_lines import locate


def test_object_members_take_the_line_of_their_key():
    text = '{\n  "a": 1,\n  "b":\n    {"c": true}\n}'
    root = locate(text)
    assert root.line == 1
    assert root.member("a").line == 2
    assert root.member("b").line == 3          # the key, not the value on line 4
    assert root.member("b").member("c").line == 4


def test_array_items_take_the_line_where_they_start():
    text = '[\n  1,\n\n  {"x": [\n    "y"\n  ]},\n  null\n]'
    root = locate(text)
    assert [item.line for item in root.items] == [2, 4, 7]
    assert root.item(1).member("x").item(0).line == 5
    assert root.item(3) is None


def test_nested_resources_like_an_arm_template():
    text = (
        '{\n'
        '  "resources": [\n'
        '    {\n'
        '      "type": "parent",\n'
        '      "resources": [\n'
        '        { "type": "child" }\n'
        '      ]\n'
        '    }\n'
        '  ]\n'
        '}\n'
    )
    parent = locate(text).member("resources").item(0)
    assert parent.line == 3
    assert parent.member("resources").item(0).line == 6


def test_escapes_and_unicode_do_not_shift_lines():
    text = '{\n  "k\\"\\n\\u00e9": "caf\\u00e9 ☃ \\\\",\n  "é✓": [\n    "x"\n  ]\n}'
    assert json.loads(text)  # the same input json.loads accepts
    root = locate(text)
    assert root.member('k"\né').line == 2
    assert root.member("é✓").line == 3
    assert root.member("é✓").item(0).line == 4


def test_crlf_and_tabs():
    text = '{\r\n\t"a": {\r\n\t\t"b": 1\r\n\t},\r\n\t"c": [ ]\r\n}'
    root = locate(text)
    assert root.member("a").line == 2
    assert root.member("a").member("b").line == 3
    assert root.member("c").line == 5


def test_empty_containers_and_scalars():
    root = locate('{"a": {}, "b": [], "c": -1.5e3, "d": false, "e": "s"}')
    assert set(root.members) == {"a", "b", "c", "d", "e"}
    assert all(node.line == 1 for node in root.members.values())


def test_duplicate_keys_keep_the_last_like_json_loads():
    root = locate('{\n"a": 1,\n"a": 2\n}')
    assert root.member("a").line == 3


@pytest.mark.parametrize("text", [
    "",
    "{",
    '{"a" 1}',
    '{"a": 1,}x',
    '[1 2]',
    '{"a": tru}',
    '{a: 1}',
    '{} trailing',
    '[1]]',
])
def test_malformed_input_returns_none(text):
    assert locate(text) is None


def test_trailing_whitespace_is_allowed():
    assert locate('{"a": 1}\n\n  ').member("a").line == 1


def test_end_line_is_where_each_value_closes():
    text = '{\n  "a": {\n    "b": [\n      1,\n      2\n    ]\n  },\n  "c": "x"\n}'
    root = locate(text)
    assert (root.line, root.end_line) == (1, 9)
    assert (root.member("a").line, root.member("a").end_line) == (2, 7)
    assert root.member("a").member("b").end_line == 6
    assert root.member("a").member("b").item(1).end_line == 5
    assert root.member("c").end_line == 8
