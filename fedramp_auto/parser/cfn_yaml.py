"""
fedramp_auto.parser.cfn_yaml
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Loads CloudFormation YAML templates into the same plain data a JSON template
gives, plus a :class:`JsonPos` tree so resources keep their source lines.

CloudFormation YAML differs from plain YAML in a few ways that matter here:

  - Short-form intrinsics are YAML tags: ``!Ref X`` becomes ``{"Ref": "X"}``,
    ``!Sub "..."`` becomes ``{"Fn::Sub": "..."}`` and so on, exactly the
    long form CloudFormation itself expands them to.  ``!GetAtt A.B`` is split
    into ``{"Fn::GetAtt": ["A", "B"]}``.
  - Unquoted dates (``AWSTemplateFormatVersion: 2010-09-09``) stay strings;
    PyYAML would otherwise turn them into ``datetime.date``.

Only PyYAML's *safe* loader is used: no Python object tags are honoured, so a
template can't make the scanner run code.

Positions follow :mod:`fedramp_auto.parser.json_lines`: a mapping member's
``line`` is the line of its key, and ``end_line`` is the last line of its
value (trailing blank lines and comments are not counted).
"""

from __future__ import annotations

from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from fedramp_auto.parser.json_lines import JsonPos

# Tags whose long form is not "Fn::<Name>"
_LONG_NAMES = {"Ref": "Ref", "Condition": "Condition"}


class _CfnLoader(yaml.SafeLoader):
    """Safe loader that understands CloudFormation's short-form tags."""


def _construct_intrinsic(loader: _CfnLoader, suffix: str, node: Node) -> dict[str, Any]:
    name = _LONG_NAMES.get(suffix, f"Fn::{suffix}")
    value: Any
    if isinstance(node, ScalarNode):
        value = loader.construct_scalar(node)
        if suffix == "GetAtt" and isinstance(value, str):
            # "Resource.Attribute" -> ["Resource", "Attribute"]; the attribute
            # itself may contain dots (e.g. Endpoint.Address)
            value = value.split(".", 1)
    elif isinstance(node, SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)  # type: ignore[arg-type]
    return {name: value}


def _construct_timestamp_as_string(loader: _CfnLoader, node: Node) -> str:
    return str(loader.construct_scalar(node))  # type: ignore[arg-type]


_CfnLoader.add_multi_constructor("!", _construct_intrinsic)
_CfnLoader.add_constructor("tag:yaml.org,2002:timestamp", _construct_timestamp_as_string)


def _last_line(mark: yaml.Mark) -> int:
    """1-based line of the last character before *mark*."""
    return mark.line + 1 if mark.column > 0 else mark.line


def _content_end(lines: list[str], end: int, start: int) -> int:
    """Step back from 1-based *end* over blank and comment-only lines."""
    while end > start and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
        end -= 1
    return end


def _position(node: Node, line: int, lines: list[str]) -> JsonPos:
    """Build the position of *node*, whose reported line is *line*."""
    pos = JsonPos(line)
    children: list[JsonPos] = []
    if isinstance(node, MappingNode):
        for key_node, value_node in node.value:
            child = _position(value_node, key_node.start_mark.line + 1, lines)
            children.append(child)
            # Only scalar keys can be looked up; CloudFormation allows no others,
            # but any key still counts towards where this mapping ends.
            if isinstance(key_node, ScalarNode):
                pos.members[str(key_node.value)] = child
    elif isinstance(node, SequenceNode):
        pos.items = children = [
            _position(item, item.start_mark.line + 1, lines) for item in node.value
        ]

    if isinstance(node, ScalarNode) or node.flow_style:
        end = _last_line(node.end_mark)
    else:
        # A block collection's end mark is where the next token starts, which
        # can be several lines on; its last child's end is accurate.
        end = max((c.end_line for c in children), default=_last_line(node.end_mark))
    pos.end_line = max(line, _content_end(lines, end, line))
    return pos


def load(text: str) -> tuple[Any, JsonPos | None]:
    """Parse one YAML document.  Returns (data, positions).

    Raises :class:`yaml.YAMLError` if *text* is not valid YAML, or holds more
    than one document.
    """
    loader = _CfnLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None, None
        data = loader.construct_document(node)
    finally:
        loader.dispose()
    return data, _position(node, node.start_mark.line + 1, text.splitlines())
