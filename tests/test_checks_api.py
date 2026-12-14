"""Offline tests for the GitHub App Checks API client."""

from __future__ import annotations

from typing import Any

import pytest

from fedramp_auto.ci.checks_api import (
    ANNOTATION_BATCH_SIZE,
    ChecksAPIError,
    GitHubAppChecksClient,
    get_pr_diff,
    publish,
)


class _Response:
    def __init__(self, status_code: int, body: dict[str, Any] | None = None) -> None:
        self.status_code = status_code
        self._body = body or {}

    def json(self) -> dict[str, Any]:
        return self._body


def _client(responses: list[_Response], jwt_seen: list[dict[str, Any]] | None = None):
    requests: list[tuple[str, str, dict[str, Any]]] = []

    def request(method, url, **kwargs):
        requests.append((method, url, kwargs))
        return responses.pop(0)

    def jwt_encoder(claims, private_key, algorithm):
        if jwt_seen is not None:
            jwt_seen.append({"claims": claims, "key": private_key, "algorithm": algorithm})
        return "app-jwt"

    client = GitHubAppChecksClient(
        "123", "private-key", "456", request=request,
        jwt_encoder=jwt_encoder, clock=lambda: 1_800_000_000,
    )
    return client, requests


def test_publishes_neutral_check_and_batches_annotations():
    responses = [
        _Response(201, {"token": "installation-token"}),
        _Response(201, {"id": 88}),
        _Response(200),
        _Response(200),
        _Response(200, {"id": 88, "conclusion": "neutral"}),
    ]
    jwt_seen: list[dict[str, Any]] = []
    client, calls = _client(responses, jwt_seen)
    annotations = [{"path": "infra/main.tf", "start_line": i + 1,
                    "end_line": i + 1, "annotation_level": "notice",
                    "title": "Evidence mapping", "message": "Maps to a control."}
                   for i in range(ANNOTATION_BATCH_SIZE + 1)]

    result = client.publish_check(
        "owner/repo", "a" * 40, "Mapping summary", "Evidence summary",
        annotations, details_url="https://github.com/owner/repo/pull/1",
    )

    assert result["conclusion"] == "neutral"
    assert len(calls) == 5
    assert calls[0][0:2] == (
        "POST", "https://api.github.com/app/installations/456/access_tokens"
    )
    assert calls[0][2]["headers"]["Authorization"] == "Bearer app-jwt"
    assert jwt_seen == [{
        "claims": {"iat": 1_799_999_940, "exp": 1_800_000_540, "iss": "123"},
        "key": "private-key", "algorithm": "RS256",
    }]

    create_payload = calls[1][2]["json"]
    assert create_payload["status"] == "in_progress"
    assert create_payload["head_sha"] == "a" * 40
    assert create_payload["details_url"] == "https://github.com/owner/repo/pull/1"
    assert all("details_url" not in call[2]["json"]["output"] for call in calls[1:])
    patches = [call[2]["json"] for call in calls[2:4]]
    assert [len(p["output"]["annotations"]) for p in patches] == [50, 1]
    assert all(p["status"] == "in_progress" for p in patches)
    final = calls[4][2]["json"]
    assert final["status"] == "completed"
    assert final["conclusion"] == "neutral"


def test_requires_owner_repo_form_and_head_sha():
    client, _ = _client([])
    with pytest.raises(ValueError, match="owner/name"):
        client.publish_check("repo", "sha", "title", "summary")
    with pytest.raises(ValueError, match="head_sha"):
        client.publish_check("owner/repo", "", "title", "summary")


def test_api_error_does_not_echo_response_body_or_credentials():
    client, _ = _client([_Response(401, {"message": "secret details"})])
    with pytest.raises(ChecksAPIError, match="HTTP 401") as error:
        client.installation_token()
    assert "secret details" not in str(error.value)
    assert "private-key" not in str(error.value)


def test_rejects_missing_installation_token():
    client, _ = _client([_Response(201, {})])
    with pytest.raises(ChecksAPIError, match="installation token"):
        client.installation_token()


def test_requires_app_credentials_for_token_exchange():
    client = GitHubAppChecksClient()
    with pytest.raises(ChecksAPIError, match="App ID and private key"):
        client.installation_token()


def test_token_only_client_refuses_token_exchange():
    calls: list[Any] = []
    client = GitHubAppChecksClient(request=lambda *a, **k: calls.append(a))
    assert client.app_id is None
    assert client.installation_id is None
    with pytest.raises(ChecksAPIError):
        client.installation_token()
    assert calls == []


def test_requires_installation_id_for_token_exchange():
    calls: list[Any] = []
    client = GitHubAppChecksClient(
        "123", "private-key", request=lambda *a, **k: calls.append(a),
        jwt_encoder=lambda *a, **k: "app-jwt",
    )
    with pytest.raises(ChecksAPIError, match="installation ID"):
        client.installation_token()
    assert calls == []


def test_rejects_missing_check_run_id():
    client, _ = _client([_Response(201, {"token": "token"}), _Response(201, {})])
    with pytest.raises(ChecksAPIError, match="check-run ID"):
        client.publish_check("owner/repo", "sha", "title", "summary")


def test_fetches_pr_diff_with_pull_request_read_auth():
    class DiffResponse:
        status_code = 200
        text = "diff --git a/main.tf b/main.tf"

    calls = []

    def http(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return DiffResponse()

    class Job:
        repo_full_name = "owner/repo"
        pr_number = 17

    assert get_pr_diff(Job(), "job-token", http) == DiffResponse.text
    assert calls[0][0:2] == (
        "GET", "https://api.github.com/repos/owner/repo/pulls/17"
    )
    assert calls[0][2]["headers"]["Accept"] == "application/vnd.github.diff"
    assert calls[0][2]["headers"]["Authorization"] == "Bearer job-token"


def test_publish_uses_job_token_and_only_sanitized_scan_summary():
    responses = [
        _Response(201, {"id": 88}),
        _Response(200, {"id": 88, "conclusion": "neutral"}),
    ]
    client, calls = _client(responses)

    class Job:
        repo_full_name = "owner/repo"
        head_sha = "b" * 40
        pr_number = 17

    result = publish(
        Job(), "job-token",
        {"coverage_pct": 62.5, "satisfied_ksi_count": 5,
         "total_ksi_count": 8, "gaps": [{"ksi_id": "KSI-B"},
                                            {"ksi_id": "KSI-A"}],
         "resources": [{"identifier": "SECRET_RESOURCE"}]},
        [], client.request,
    )
    assert result["conclusion"] == "neutral"
    assert calls[0][2]["headers"]["Authorization"] == "Bearer job-token"
    payload = calls[0][2]["json"]
    summary = payload["output"]["summary"]
    assert "62.5% (5/8)" in summary
    assert "KSI-A, KSI-B" in summary
    assert "SECRET_RESOURCE" not in summary
