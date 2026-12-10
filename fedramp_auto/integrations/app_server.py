"""
fedramp_auto.integrations.app_server
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
The HTTP side of the self-hosted GitHub App receiver: accepts webhook POSTs,
answers at once, and queues scan jobs for a single worker thread so GitHub's
10-second delivery timeout is never hit.

It binds to 127.0.0.1 by default. Exposing it to GitHub (reverse proxy,
tunnel, TLS) is the operator's choice; no hosted service is involved.

Logs carry only the delivery id, repository, pull request number and outcome:
never payloads, code, tokens or secrets.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from fedramp_auto.integrations.app_worker import Worker
from fedramp_auto.integrations.github_app import (
    MAX_BODY_BYTES,
    DeliveryCache,
    ScanJob,
    handle_delivery,
)

log = logging.getLogger(__name__)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787


def make_server(
    secret: str,
    run_job: Callable[[ScanJob], Any],
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> tuple[ThreadingHTTPServer, Worker]:
    """Build (but don't start) the receiver and its worker."""
    if not secret:
        raise ValueError("a webhook secret is required; unsigned deliveries are never accepted")
    worker = Worker(run_job)
    deliveries = DeliveryCache()

    class Handler(BaseHTTPRequestHandler):
        server_version = "fedramp-auto"
        sys_version = ""

        def _answer(self, status: int, reason: str) -> None:
            body = reason.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # health check for the operator's proxy
            self._answer(200, "fedramp-auto receiver ok")

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._answer(411, "Content-Length required")
                return
            if length < 0 or length > MAX_BODY_BYTES:
                self._answer(413, "body too large")
                return
            body = self.rfile.read(length)
            headers = {k.lower(): v for k, v in self.headers.items()}
            decision = handle_delivery(headers, body, secret, deliveries)
            if decision.job is not None:
                worker.submit(decision.job)
                log.info("queued delivery %s for %s#%s", decision.job.delivery_id,
                         decision.job.repo_full_name, decision.job.pr_number)
            else:
                log.info("delivery %s: %s %s", headers.get("x-github-delivery", "-"),
                         decision.status, decision.reason)
            self._answer(decision.status, decision.reason)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass  # request lines are logged above, without query strings or bodies

    return ThreadingHTTPServer((host, port), Handler), worker


def serve(secret: str, run_job: Callable[[ScanJob], Any],
          host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> None:
    """Run the receiver until interrupted."""
    server, worker = make_server(secret, run_job, host, port)
    worker.start()
    log.info("listening on http://%s:%s", host, server.server_address[1])
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        worker.stop(timeout=30)
