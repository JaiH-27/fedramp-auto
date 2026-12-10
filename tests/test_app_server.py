"""Tests for fedramp_auto.integrations.app_server (real HTTP on localhost)"""

import hashlib
import hmac
import http.client
import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest

from fedramp_auto.integrations.app_server import make_server

SECRET = "test-webhook-secret"
PR = json.dumps({
    "action": "synchronize",
    "installation": {"id": 9},
    "repository": {"full_name": "acme/infra", "clone_url": "https://github.com/acme/infra.git"},
    "pull_request": {"number": 3, "head": {"sha": "h" * 40}, "base": {"sha": "b" * 40}},
}).encode()


@pytest.fixture
def receiver():
    jobs, got_job = [], threading.Event()

    def run_job(job):
        jobs.append(job)
        got_job.set()

    server, worker = make_server(SECRET, run_job, port=0)
    worker.start()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], jobs, got_job
    server.shutdown()
    server.server_close()
    worker.stop(5)


def _post(port, body, event="pull_request", delivery="d-1", secret=SECRET, headers=None):
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/", body, {"X-GitHub-Event": event, "X-GitHub-Delivery": delivery,
                                     "X-Hub-Signature-256": sig, **(headers or {})})
    resp = conn.getresponse()
    return resp.status, resp.read().decode()


def test_signed_pull_request_is_accepted_and_runs(receiver):
    port, jobs, got_job = receiver
    assert _post(port, PR) == (202, "queued")
    assert got_job.wait(5)
    assert (jobs[0].repo_full_name, jobs[0].pr_number, jobs[0].installation_id) == (
        "acme/infra", 3, 9)


def test_wrong_secret_is_rejected_and_nothing_runs(receiver):
    port, jobs, got_job = receiver
    assert _post(port, PR, secret="wrong")[0] == 401
    assert not got_job.wait(0.3) and jobs == []


def test_redelivery_runs_once(receiver):
    port, jobs, got_job = receiver
    assert _post(port, PR, delivery="same")[0] == 202
    assert _post(port, PR, delivery="same")[0] == 200
    assert got_job.wait(5)
    assert len(jobs) == 1


def test_ping_and_health_check(receiver):
    port, _, _ = receiver
    assert _post(port, b'{"zen": "z"}', event="ping") == (200, "pong")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/")
    assert conn.getresponse().status == 200


def test_declared_oversized_body_is_refused_before_reading(receiver):
    port, _, _ = receiver
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest("POST", "/")
    conn.putheader("Content-Length", str(26 * 1024 * 1024))
    conn.endheaders()
    assert conn.getresponse().status == 413


def test_a_secret_is_required():
    with pytest.raises(ValueError):
        make_server("", lambda job: None, port=0)
