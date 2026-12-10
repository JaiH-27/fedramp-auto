"""Tests for fedramp_auto.integrations.github_app"""

import hashlib
import hmac
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest

from fedramp_auto.integrations.github_app import (
    MAX_BODY_BYTES,
    DeliveryCache,
    handle_delivery,
    verify_signature,
)

SECRET = "test-webhook-secret"


def _sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _pr_body(action: str = "opened") -> bytes:
    return json.dumps({
        "action": action,
        "installation": {"id": 42},
        "repository": {"full_name": "acme/infra", "clone_url": "https://github.com/acme/infra.git"},
        "pull_request": {"number": 7, "head": {"sha": "h" * 40}, "base": {"sha": "b" * 40}},
    }).encode()


def _headers(body: bytes, event: str = "pull_request", delivery: str = "d-1", sig=None):
    return {"x-github-event": event, "x-github-delivery": delivery,
            "x-hub-signature-256": _sign(body) if sig is None else sig}


def test_signature_accepts_only_the_exact_body_and_secret():
    body = b'{"a":1}'
    assert verify_signature(SECRET, body, _sign(body))
    upper_hex = "sha256=" + _sign(body)[7:].upper()
    assert verify_signature(SECRET.encode(), body, upper_hex)
    assert not verify_signature(SECRET, body + b" ", _sign(body))
    assert not verify_signature("other", body, _sign(body))
    assert not verify_signature(SECRET, body, None)
    assert not verify_signature(SECRET, body, "sha1=" + _sign(body)[7:])
    assert not verify_signature("", body, _sign(body, ""))


@pytest.mark.parametrize("action", ["opened", "synchronize", "reopened"])
def test_head_changing_pull_request_actions_are_queued(action):
    body = _pr_body(action)
    decision = handle_delivery(_headers(body), body, SECRET, DeliveryCache())
    assert decision.status == 202
    job = decision.job
    assert (job.installation_id, job.repo_full_name, job.pr_number) == (42, "acme/infra", 7)
    assert (job.head_sha, job.base_sha, job.delivery_id) == ("h" * 40, "b" * 40, "d-1")


def test_bad_signature_is_rejected_before_parsing():
    body = b"not json at all"
    decision = handle_delivery(_headers(body, sig="sha256=00"), body, SECRET, DeliveryCache())
    assert (decision.status, decision.job) == (401, None)


def test_oversized_body_is_rejected():
    body = b" " * (MAX_BODY_BYTES + 1)
    assert handle_delivery(_headers(body), body, SECRET, DeliveryCache()).status == 413


def test_ping_and_other_events_are_not_queued():
    body = b'{"zen": "Keep it logically awesome."}'
    assert handle_delivery(_headers(body, "ping"), body, SECRET, DeliveryCache()).status == 200
    assert handle_delivery(_headers(body, "push"), body, SECRET, DeliveryCache()).status == 204


@pytest.mark.parametrize("action", ["closed", "labeled", "edited", None])
def test_other_pull_request_actions_are_ignored(action):
    body = _pr_body(action)
    decision = handle_delivery(_headers(body), body, SECRET, DeliveryCache())
    assert (decision.status, decision.job) == (204, None)


def test_malformed_payloads_are_400():
    for body in (b"{", b"[]", json.dumps({"action": "opened"}).encode()):
        assert handle_delivery(_headers(body), body, SECRET, DeliveryCache()).status == 400


def test_redelivery_is_dropped():
    cache, body = DeliveryCache(), _pr_body()
    assert handle_delivery(_headers(body), body, SECRET, cache).status == 202
    again = handle_delivery(_headers(body), body, SECRET, cache)
    assert (again.status, again.job) == (200, None)


def test_delivery_cache_forgets_oldest():
    cache = DeliveryCache(size=2)
    assert not cache.seen("a") and not cache.seen("b") and not cache.seen("c")
    assert not cache.seen("a")  # evicted, so seen as new again
    assert cache.seen("c")
