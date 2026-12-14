"""The LLM fallbacks must bound every Ollama call (#38). No Ollama server is needed."""

from __future__ import annotations

from typing import Any

import pytest

from fedramp_auto.advisor import remediation
from fedramp_auto.advisor.remediation import RemediationAdvisor
from fedramp_auto.gaps.detector import detect_gaps
from fedramp_auto.mapper import control_mapper
from fedramp_auto.mapper.control_mapper import ControlMapper
from fedramp_auto.parser.terraform import ParsedResource


class _FakeClient:
    """Stands in for ollama.Client and records how it was built and called."""

    instances: list[_FakeClient] = []

    def __init__(self, host: str | None = None, **kwargs: Any) -> None:
        self.host = host
        self.kwargs = kwargs
        self.chat_kwargs: dict[str, Any] = {}
        _FakeClient.instances.append(self)

    def chat(self, **kwargs: Any) -> dict[str, Any]:
        self.chat_kwargs = kwargs
        return {"message": {"content": "[]"}}


class _TimingOutClient(_FakeClient):
    def chat(self, **kwargs: Any) -> dict[str, Any]:
        raise TimeoutError("timed out")


@pytest.fixture(autouse=True)
def _reset():
    _FakeClient.instances.clear()


def _unknown_resource() -> ParsedResource:
    return ParsedResource("made_up_resource_type", "x", {}, "main.tf")


def test_mapper_passes_timeout_and_caps_generation(monkeypatch):
    monkeypatch.setattr(control_mapper.ollama, "Client", _FakeClient)
    ControlMapper(timeout=7).map_resource(_unknown_resource())

    (client,) = _FakeClient.instances
    assert client.kwargs["timeout"] == 7
    assert client.chat_kwargs["options"]["num_predict"] == control_mapper.LLM_MAX_TOKENS


def test_mapper_reads_timeout_from_env(monkeypatch):
    monkeypatch.setenv("OLLAMA_TIMEOUT", "11")
    monkeypatch.setattr(control_mapper.ollama, "Client", _FakeClient)
    ControlMapper().map_resource(_unknown_resource())
    assert _FakeClient.instances[0].kwargs["timeout"] == 11


def test_mapper_timeout_falls_back_to_static_result(monkeypatch):
    monkeypatch.setattr(control_mapper.ollama, "Client", _TimingOutClient)
    mapping = ControlMapper(timeout=1).map_resource(_unknown_resource())
    assert mapping.controls == []


def test_remediation_passes_timeout_and_caps_generation(monkeypatch):
    monkeypatch.setattr(remediation.ollama, "Client", _FakeClient)
    gap = next(
        g for g in detect_gaps([], baseline="moderate").gaps
        if g.ksi.ksi_id not in remediation._LIBRARIES["aws"]
    )
    RemediationAdvisor(timeout=9).advise_gap(gap)

    (client,) = _FakeClient.instances
    assert client.kwargs["timeout"] == 9
    assert client.chat_kwargs["options"]["num_predict"] == remediation.LLM_MAX_TOKENS
