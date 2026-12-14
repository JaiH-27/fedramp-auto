"""Tests for fedramp_auto.integrations.app_worker"""

import subprocess
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest

from fedramp_auto.integrations import app_worker
from fedramp_auto.integrations.app_worker import Worker, git_env, process_job
from fedramp_auto.integrations.github_app import ScanJob

FIXTURE_TF = Path(__file__).parent / "fixtures" / "terraform" / "main.tf"


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


def _job(clone_url="unused", head="h" * 40):
    return ScanJob("d-1", 1, "acme/infra", clone_url, 7, head, "b" * 40)


def test_git_env_keeps_the_token_out_of_arguments():
    env = git_env("ghs_example")
    assert env["GIT_CONFIG_KEY_0"] == "http.extraHeader"
    assert env["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic ")
    assert "ghs_example" not in env["GIT_CONFIG_VALUE_0"]  # base64, not the raw token
    assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_end_to_end_with_a_local_repository(tmp_path):
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q")
    _git(origin, "config", "user.email", "t@example.invalid")
    _git(origin, "config", "user.name", "t")
    (origin / "infra").mkdir()
    (origin / "infra" / "main.tf").write_bytes(FIXTURE_TF.read_bytes())
    _git(origin, "add", ".")
    _git(origin, "commit", "-qm", "infra")
    head = _git(origin, "rev-parse", "HEAD")

    diff = ("diff --git a/infra/main.tf b/infra/main.tf\n--- a/infra/main.tf\n"
            "+++ b/infra/main.tf\n@@ -53 +53 @@\n-  enable_key_rotation = false\n"
            "+  enable_key_rotation = true\n")
    published, seen_dirs = [], []

    def fetch(job, token, dest):
        seen_dirs.append(dest.parent)
        app_worker.fetch_head(job, token, dest)

    notes = process_job(_job(origin.as_uri(), head), "token", lambda job: diff,
                        lambda job, result, ann: published.append((result, ann)), fetch=fetch)

    assert [(n["path"], n["start_line"]) for n in notes] == [("infra/main.tf", 53)]
    assert notes[0]["title"].startswith("aws_kms_key.app_key maps to ")
    assert published and published[0][1] == notes
    assert not seen_dirs[0].exists()  # checkout deleted after the scan


def test_scan_failure_keeps_scanner_stderr_out_of_the_exception(tmp_path, monkeypatch):
    secret = "resource aws_s3_bucket private-data /home/alice/infra/main.tf"

    def fake_run(*_args, **_kwargs):
        return subprocess.CompletedProcess([], 2, stdout="", stderr=secret)

    monkeypatch.setattr(app_worker.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError) as excinfo:
        app_worker.scan_checkout(tmp_path, tmp_path / "out")
    assert str(excinfo.value) == "scan failed (exit 2)"
    assert "private-data" not in repr(excinfo.value)


def test_temp_dir_is_removed_when_the_scan_fails():
    dirs = []

    def fetch(job, token, dest):
        dest.mkdir()
        (dest / "secret.tf").write_text("x")
        dirs.append(dest.parent)

    def scan(repo, out):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        process_job(_job(), "t", lambda j: "", lambda *a: None, fetch=fetch, scan=scan)
    assert not dirs[0].exists()


def test_nothing_is_published_when_the_diff_cannot_be_read():
    published = []

    def get_diff(job):
        raise OSError("api down")

    with pytest.raises(OSError):
        process_job(_job(), "t", get_diff, lambda *a: published.append(a),
                    fetch=lambda j, t, d: d.mkdir(), scan=lambda r, o: {"resources": []})
    assert published == []


def test_worker_runs_jobs_in_order_and_survives_failures():
    done, finished = [], threading.Event()

    def run(job):
        if job.pr_number == 1:
            raise ValueError("bad job")
        done.append(job.pr_number)
        if job.pr_number == 3:
            finished.set()

    worker = Worker(run)
    worker.start()
    for n in (1, 2, 3):
        worker.submit(ScanJob("d", 1, "r", "u", n, "h", "b"))
    assert finished.wait(5)
    worker.stop(5)
    assert done == [2, 3]


def test_make_run_job_mints_a_token_per_job_and_passes_it_on():
    from fedramp_auto.integrations.app_worker import make_run_job

    minted, calls = [], []

    def mint(job):
        minted.append(job.installation_id)
        return f"tok-{len(minted)}"

    run = make_run_job(
        mint,
        get_pr_diff=lambda job, token: calls.append(("diff", token)) or "",
        publish=lambda job, token, result, notes: calls.append(("publish", token)),
        fetch=lambda job, token, dest: (calls.append(("fetch", token)), dest.mkdir()),
        scan=lambda repo, out: {"resources": []},
    )
    run(_job())
    run(_job())
    assert minted == [1, 1]
    assert calls == [("fetch", "tok-1"), ("diff", "tok-1"), ("publish", "tok-1"),
                     ("fetch", "tok-2"), ("diff", "tok-2"), ("publish", "tok-2")]
