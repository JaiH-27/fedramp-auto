"""
fedramp_auto.integrations.app_worker
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Runs one queued GitHub App scan job on the operator's machine:

  1. fetch the pull request's head commit (depth 1) into a new temp dir;
  2. scan it with the normal ``fedramp-auto scan`` (LLM off unless enabled);
  3. read the changed lines from the pull request diff;
  4. build notice-level annotations for the changed resources;
  5. hand the result to ``publish`` (the Checks API client);
  6. delete the temp dir, whether or not the job succeeded.

Fetching the diff and publishing are passed in, so this module never talks
to the GitHub API itself. The installation token reaches git through
``GIT_CONFIG_*`` environment variables, so it is not in the command line,
the remote URL or ``.git/config``.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import queue
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fedramp_auto.ci.annotations import build_annotations
from fedramp_auto.ci.changed_lines import parse_changed_lines
from fedramp_auto.integrations.github_app import ScanJob

log = logging.getLogger(__name__)

GetDiff = Callable[[ScanJob], str]
Publish = Callable[[ScanJob, dict[str, Any], list[dict[str, Any]]], None]


def git_env(token: str) -> dict[str, str]:
    """Environment that authenticates git over HTTPS with *token*, without prompting."""
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    env = dict(os.environ)
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
    })
    return env


def fetch_head(job: ScanJob, token: str, dest: Path) -> None:
    """Check out *job*'s head commit, and nothing else, into *dest*."""
    env = git_env(token)
    for args in (
        ["init", "-q", str(dest)],
        ["-C", str(dest), "fetch", "-q", "--depth=1", "--no-tags", job.clone_url, job.head_sha],
        ["-C", str(dest), "checkout", "-q", "--detach", "FETCH_HEAD"],
    ):
        subprocess.run(["git", *args], env=env, check=True, capture_output=True, timeout=300)


def scan_checkout(repo: Path, out: Path, use_llm: bool = False) -> dict[str, Any]:
    """Run ``fedramp-auto scan`` on *repo* and return its scan_result.json."""
    cmd = [sys.executable, "-m", "fedramp_auto.cli.main", "scan", str(repo), "-o", str(out)]
    if not use_llm:
        cmd.append("--no-llm")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    result = out / "scan_result.json"
    if not result.is_file():
        # The worker logs this exception. Scanner stderr can echo paths and
        # fragments of the scanned files, so only the exit code goes in it.
        raise RuntimeError(f"scan failed (exit {proc.returncode})")
    return json.loads(result.read_text(encoding="utf-8"))


def _force_remove(func, path, _exc) -> None:
    """git leaves read-only pack files, which Windows won't delete as they are."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


def remove_tree(path: Path) -> None:
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_force_remove)
    else:  # pragma: no cover - Python 3.11
        shutil.rmtree(path, onerror=_force_remove)


def process_job(
    job: ScanJob,
    token: str,
    get_diff: GetDiff,
    publish: Publish,
    *,
    fetch: Callable[[ScanJob, str, Path], None] = fetch_head,
    scan: Callable[[Path, Path], dict[str, Any]] = scan_checkout,
) -> list[dict[str, Any]]:
    """Scan one pull request head and publish its annotations; returns them."""
    workdir = Path(tempfile.mkdtemp(prefix="fedramp-auto-")).resolve()
    try:
        repo = workdir / "repo"
        fetch(job, token, repo)
        result = scan(repo, workdir / "out")
        changed = parse_changed_lines(get_diff(job))
        annotations = build_annotations(result, changed, repo_root=repo)
    finally:
        remove_tree(workdir)
    publish(job, result, annotations)
    return annotations


class Worker:
    """One background thread that runs queued jobs in order."""

    def __init__(self, run: Callable[[ScanJob], Any]) -> None:
        self._run = run
        self._jobs: queue.Queue[ScanJob | None] = queue.Queue()
        self._thread = threading.Thread(target=self._loop, name="fedramp-auto-worker",
                                        daemon=True)

    def start(self) -> None:
        self._thread.start()

    def submit(self, job: ScanJob) -> None:
        self._jobs.put(job)

    def stop(self, timeout: float | None = None) -> None:
        self._jobs.put(None)
        self._thread.join(timeout)

    def _loop(self) -> None:
        while (job := self._jobs.get()) is not None:
            try:
                self._run(job)
            except Exception:  # one bad job must not stop the receiver
                log.exception("job %s for %s#%s failed", job.delivery_id,
                              job.repo_full_name, job.pr_number)


def make_run_job(
    mint_token: Callable[[ScanJob], str],
    get_pr_diff: Callable[[ScanJob, str], str],
    publish: Callable[[ScanJob, str, dict[str, Any], list[dict[str, Any]]], None],
    **process_kwargs: Any,
) -> Callable[[ScanJob], list[dict[str, Any]]]:
    """A worker callback that mints a fresh installation token for every job.

    Installation tokens expire after an hour, so one minted at startup would
    fail later; minting per job also scopes each token to that installation.
    """
    def run_job(job: ScanJob) -> list[dict[str, Any]]:
        token = mint_token(job)
        return process_job(
            job, token,
            get_diff=lambda j: get_pr_diff(j, token),
            publish=lambda j, result, notes: publish(j, token, result, notes),
            **process_kwargs,
        )
    return run_job
