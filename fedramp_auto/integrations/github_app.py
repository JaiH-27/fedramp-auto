"""
fedramp_auto.integrations.github_app
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Intake for a self-hosted GitHub App: decides whether a webhook delivery is
genuine and whether it asks for a scan. Nothing here talks to GitHub or runs
a scan; the receiver hands accepted jobs to a worker.

A delivery is processed only when:

  1. the body is at most ``MAX_BODY_BYTES`` (GitHub's own limit);
  2. ``X-Hub-Signature-256`` is a valid HMAC-SHA256 of the raw body under the
     App's webhook secret (checked before the body is parsed);
  3. its ``X-GitHub-Delivery`` id hasn't been seen recently (GitHub redelivers);
  4. it is a ``pull_request`` event whose action changes the head
     (opened, synchronize, reopened).

``ping`` is acknowledged; every other event is ignored.

Uses only the standard library.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

MAX_BODY_BYTES = 25 * 1024 * 1024
SCAN_ACTIONS = frozenset({"opened", "synchronize", "reopened"})


def verify_signature(secret: str | bytes, body: bytes, header: str | None) -> bool:
    """True when *header* is ``sha256=<hex>`` of *body* signed with *secret*."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    key = secret.encode() if isinstance(secret, str) else secret
    expected = hmac.new(key, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header[len("sha256="):].strip().lower())


class DeliveryCache:
    """Remembers the last *size* delivery ids so redeliveries are dropped."""

    def __init__(self, size: int = 1000) -> None:
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._size = size

    def seen(self, delivery_id: str) -> bool:
        """Record *delivery_id*; True if it was already recorded."""
        if delivery_id in self._seen:
            self._seen.move_to_end(delivery_id)
            return True
        self._seen[delivery_id] = None
        if len(self._seen) > self._size:
            self._seen.popitem(last=False)
        return False


@dataclass(frozen=True)
class ScanJob:
    """Everything the worker needs to scan one pull request head."""

    delivery_id: str
    installation_id: int
    repo_full_name: str
    clone_url: str
    pr_number: int
    head_sha: str
    base_sha: str


@dataclass(frozen=True)
class Decision:
    status: int          # HTTP status to answer GitHub with
    reason: str
    job: ScanJob | None = None


def _job(delivery_id: str, payload: dict[str, Any]) -> ScanJob:
    pr, repo = payload["pull_request"], payload["repository"]
    return ScanJob(
        delivery_id=delivery_id,
        installation_id=int(payload["installation"]["id"]),
        repo_full_name=str(repo["full_name"]),
        clone_url=str(repo["clone_url"]),
        pr_number=int(pr["number"]),
        head_sha=str(pr["head"]["sha"]),
        base_sha=str(pr["base"]["sha"]),
    )


def handle_delivery(
    headers: dict[str, str],
    body: bytes,
    secret: str | bytes,
    deliveries: DeliveryCache,
) -> Decision:
    """Decide how to answer one webhook delivery. *headers* keys are lower-case."""
    if len(body) > MAX_BODY_BYTES:
        return Decision(413, "body too large")
    if not verify_signature(secret, body, headers.get("x-hub-signature-256")):
        return Decision(401, "bad or missing signature")

    event = headers.get("x-github-event", "")
    delivery_id = headers.get("x-github-delivery", "")
    if event == "ping":
        return Decision(200, "pong")
    if event != "pull_request":
        return Decision(204, f"ignored event {event or '(none)'}")

    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return Decision(400, "body is not JSON")
    if not isinstance(payload, dict):
        return Decision(400, "body is not a JSON object")
    action = payload.get("action")
    if action not in SCAN_ACTIONS:
        return Decision(204, f"ignored action {action}")
    try:
        job = _job(delivery_id, payload)
    except (KeyError, TypeError, ValueError):
        return Decision(400, "pull_request payload is missing fields")

    if delivery_id and deliveries.seen(delivery_id):
        return Decision(200, "duplicate delivery")
    return Decision(202, "queued", job)
