"""Minimal GitHub Checks API client for a self-hosted GitHub App receiver.

This module sends only check-run metadata and caller-provided annotations. It
never uploads repository contents or scan resource attributes.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import requests

API_ROOT = "https://api.github.com"
API_VERSION = "2022-11-28"
ANNOTATION_BATCH_SIZE = 50


class ChecksAPIError(RuntimeError):
    """GitHub rejected an authentication or Checks API request."""


Request = Callable[..., Any]
JwtEncoder = Callable[..., str]


class GitHubAppChecksClient:
    """Create neutral check runs using an App installation token.

    ``request`` is injected for offline tests. PyJWT is imported only when a
    JWT is needed, so the base installation does not require the App extra.
    """

    def __init__(
        self,
        app_id: str | int | None = None,
        private_key: str | None = None,
        installation_id: str | int | None = None,
        *,
        request: Request = requests.request,
        jwt_encoder: JwtEncoder | None = None,
        clock: Callable[[], float] = time.time,
        api_root: str = API_ROOT,
    ) -> None:
        self.app_id = str(app_id) if app_id is not None else None
        self.private_key = private_key
        self.installation_id = str(installation_id) if installation_id is not None else None
        self.request = request
        self.jwt_encoder = jwt_encoder
        self.clock = clock
        self.api_root = api_root.rstrip("/")

    def _jwt(self) -> str:
        if self.app_id is None or self.private_key is None:
            raise ChecksAPIError("App ID and private key are required for App authentication")
        encoder = self.jwt_encoder
        if encoder is None:
            try:
                import jwt
            except ImportError as exc:
                raise ChecksAPIError(
                    "GitHub App authentication requires the optional extra: "
                    "pip install 'fedramp-auto[github-app]'"
                ) from exc
            encoder = jwt.encode
        now = int(self.clock())
        token = encoder(
            {"iat": now - 60, "exp": now + 540, "iss": self.app_id},
            self.private_key,
            algorithm="RS256",
        )
        return token.decode("ascii") if isinstance(token, bytes) else str(token)

    def _call(
        self,
        method: str,
        path: str,
        token: str,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = self.request(
            method,
            f"{self.api_root}{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": API_VERSION,
            },
            json=dict(payload) if payload is not None else None,
            timeout=15,
        )
        if not 200 <= response.status_code < 300:
            raise ChecksAPIError(
                f"GitHub API {method} {path} failed with HTTP {response.status_code}"
            )
        if response.status_code == 204:
            return {}
        body = response.json()
        if not isinstance(body, dict):
            raise ChecksAPIError(f"GitHub API {method} {path} returned an invalid response")
        return body

    def installation_token(self) -> str:
        """Exchange an App JWT for a scoped installation access token."""
        app_jwt = self._jwt()
        if self.installation_id is None:
            raise ChecksAPIError("installation ID is required for App authentication")
        body = self._call(
            "POST",
            f"/app/installations/{self.installation_id}/access_tokens",
            app_jwt,
            {},
        )
        token = body.get("token")
        if not isinstance(token, str) or not token:
            raise ChecksAPIError("GitHub did not return an installation token")
        return token

    def publish_check(
        self,
        repository: str,
        head_sha: str,
        title: str,
        summary: str,
        annotations: Sequence[Mapping[str, Any]] = (),
        *,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        """Create a check, upload annotations in batches, and finish neutral."""
        if repository.count("/") != 1 or not all(repository.split("/")):
            raise ValueError("repository must be in owner/name form")
        if not head_sha:
            raise ValueError("head_sha is required")
        token = self.installation_token()
        return self.publish_check_with_token(
            repository, head_sha, title, summary, annotations, token=token,
            details_url=details_url,
        )

    def publish_check_with_token(
        self,
        repository: str,
        head_sha: str,
        title: str,
        summary: str,
        annotations: Sequence[Mapping[str, Any]] = (),
        *,
        token: str,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        """Publish using a job-scoped installation token already minted by caller."""
        if repository.count("/") != 1 or not all(repository.split("/")):
            raise ValueError("repository must be in owner/name form")
        if not head_sha:
            raise ValueError("head_sha is required")

        path = f"/repos/{repository}/check-runs"
        output: dict[str, Any] = {"title": title, "summary": summary}
        create_payload: dict[str, Any] = {
            "name": "FedRAMP-Auto control mapping", "head_sha": head_sha,
            "status": "in_progress", "output": output,
        }
        if details_url:
            # details_url is a top-level check-run field, not part of output.
            create_payload["details_url"] = details_url
        created = self._call("POST", path, token, create_payload)
        check_id = created.get("id")
        if not isinstance(check_id, int):
            raise ChecksAPIError("GitHub did not return a check-run ID")

        update_path = f"{path}/{check_id}"
        batches = [annotations[i:i + ANNOTATION_BATCH_SIZE]
                   for i in range(0, len(annotations), ANNOTATION_BATCH_SIZE)]
        for batch in batches:
            self._call(
                "PATCH", update_path, token,
                {"status": "in_progress", "output": {**output, "annotations": list(batch)}},
            )
        completed = self._call(
            "PATCH", update_path, token,
            {"status": "completed", "conclusion": "neutral", "output": output},
        )
        return completed or created


def installation_token(
    app_id: str | int,
    private_key_pem: str,
    installation_id: str | int,
    http: Request = requests.request,
) -> str:
    """Mint one installation token; call once for each queued scan job."""
    return GitHubAppChecksClient(
        app_id, private_key_pem, installation_id, request=http
    ).installation_token()


def get_pr_diff(job: Any, token: str, http: Request = requests.request) -> str:
    """Fetch GitHub's PR diff without exposing repository contents elsewhere."""
    owner, repo = job.repo_full_name.split("/", 1)
    response = http(
        "GET",
        f"{API_ROOT}/repos/{owner}/{repo}/pulls/{job.pr_number}",
        headers={
            "Accept": "application/vnd.github.diff",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": API_VERSION,
        },
        timeout=30,
    )
    if not 200 <= response.status_code < 300:
        raise ChecksAPIError(
            f"GitHub API GET pull request diff failed with HTTP {response.status_code}"
        )
    return response.text


def publish(
    job: Any,
    token: str,
    scan_result: Mapping[str, Any],
    annotations: Sequence[Mapping[str, Any]],
    http: Request = requests.request,
) -> dict[str, Any]:
    """Publish sanitized coverage/gap metadata and annotations to a neutral check."""
    gaps = scan_result.get("gaps") or []
    gap_ids = sorted({
        str(gap.get("ksi_id")) for gap in gaps
        if isinstance(gap, Mapping) and gap.get("ksi_id")
    })
    mapped = scan_result.get("satisfied_ksi_count", 0)
    total = scan_result.get("total_ksi_count", 0)
    coverage = scan_result.get("coverage_pct", 0)
    summary = (
        f"KSI coverage: {coverage}% ({mapped}/{total}).\n\n"
        "This check reports evidence mappings only; it is not a pass/fail or "
        "compliance result.\n\n"
        f"Gap KSI IDs: {', '.join(gap_ids) if gap_ids else 'none'}"
    )
    owner, repo = job.repo_full_name.split("/", 1)
    client = GitHubAppChecksClient(request=http)
    return client.publish_check_with_token(
        job.repo_full_name,
        job.head_sha,
        "FedRAMP-Auto control mapping",
        summary,
        annotations,
        token=token,
        details_url=f"https://github.com/{owner}/{repo}/pull/{job.pr_number}",
    )
