"""Tests for the serve-app command's start-up checks (no server is started)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from typer.testing import CliRunner

from fedramp_auto.cli import main as cli
from fedramp_auto.cli.main import app

ENV = {"FEDRAMP_APP_ID": "123", "FEDRAMP_APP_WEBHOOK_SECRET": "s"}


def test_refuses_to_start_without_its_secrets(monkeypatch):
    for name in cli.APP_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(app, ["serve-app"])
    assert result.exit_code == 1
    assert "FEDRAMP_APP_WEBHOOK_SECRET" in result.output


def test_reports_an_unreadable_private_key(monkeypatch, tmp_path):
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("FEDRAMP_APP_PRIVATE_KEY_FILE", str(tmp_path / "missing.pem"))
    result = CliRunner().invoke(app, ["serve-app"])
    assert result.exit_code == 1
    assert "private key" in result.output or "PyJWT" in result.output


def test_wires_the_receiver_without_listening(monkeypatch, tmp_path):
    key = tmp_path / "app.pem"
    key.write_text("-----BEGIN RSA PRIVATE KEY-----\n")
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("FEDRAMP_APP_PRIVATE_KEY_FILE", str(key))
    monkeypatch.setitem(sys.modules, "jwt", type(sys)("jwt"))  # extra may not be installed
    started = {}
    monkeypatch.setattr("fedramp_auto.integrations.app_server.serve",
                        lambda secret, run_job, host, port: started.update(
                            secret=secret, run_job=run_job, host=host, port=port))
    result = CliRunner().invoke(app, ["serve-app", "--port", "9999"])
    assert result.exit_code == 0, result.output
    assert started["secret"] == "s"
    assert (started["host"], started["port"]) == ("127.0.0.1", 9999)
    assert callable(started["run_job"])
    assert "s" not in result.output.split()  # secret never echoed
