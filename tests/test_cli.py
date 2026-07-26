from __future__ import annotations

import io
import json
import sys

import pytest
from conftest import FakeProvider, proposal, request_for

import forgehand.cli as cli
from forgehand.provider import ProviderConfig


class BinaryInput:
    def __init__(self, value: bytes) -> None:
        self.buffer = io.BytesIO(value)


def test_capabilities_is_exactly_one_json_object(capsys):
    assert cli.main(["capabilities", "--protocol", "local-worker/v1"]) == 0
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert len(lines) == 1
    value = json.loads(lines[0])
    assert value["protocol"] == "local-worker/v1"
    assert value["features"]["context"]["explicit_files_only"] is True
    assert value["privacy"]["network"] == "provider_loopback_only"
    assert captured.err == ""


def test_capabilities_refuses_when_kernel_isolation_is_unavailable(monkeypatch, capsys):
    monkeypatch.setattr(cli, "network_isolation_supported", lambda: False)
    assert cli.main(["capabilities", "--protocol", "local-worker/v1"]) == 20
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_version(capsys):
    with pytest.raises(SystemExit) as raised:
        cli.main(["--version"])
    assert raised.value.code == 0
    assert capsys.readouterr().out == "forgehand 0.1.0\n"


def test_invalid_run_is_one_terminal_event_with_exit_20(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", BinaryInput(b'{"unknown":true}'))
    assert cli.main(["run", "--protocol", "local-worker/v1"]) == 20
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["event"] == "protocol.error"
    assert captured.err == ""


def test_cli_success_exit_and_ndjson_only(repo, monkeypatch, capsys):
    request = request_for(repo)
    fake = FakeProvider(proposal(request))
    monkeypatch.setattr(sys, "stdin", BinaryInput(json.dumps(request).encode()))
    monkeypatch.setattr(cli, "load_config", lambda: ProviderConfig())
    monkeypatch.setattr(cli, "make_provider", lambda _: fake)
    assert cli.main(["run", "--protocol", "local-worker/v1"]) == 0
    captured = capsys.readouterr()
    events = [json.loads(line) for line in captured.out.splitlines()]
    assert events[-1]["event"] == "run.finished"
    assert events[-1]["status"] == "succeeded"
    assert captured.err == ""


def test_cli_task_failure_exit_10(repo, monkeypatch, capsys):
    request = request_for(repo)
    monkeypatch.setattr(sys, "stdin", BinaryInput(json.dumps(request).encode()))
    monkeypatch.setattr(cli, "load_config", lambda: ProviderConfig())
    monkeypatch.setattr(cli, "make_provider", lambda _: FakeProvider(["not-json", "not-json"]))
    assert cli.main(["run", "--protocol", "local-worker/v1"]) == 10
    captured = capsys.readouterr()
    assert json.loads(captured.out.splitlines()[-1])["status"] == "refused"
    assert captured.err == ""


def test_cli_internal_failure_exit_30(repo, monkeypatch, capsys):
    request = request_for(repo)
    monkeypatch.setattr(sys, "stdin", BinaryInput(json.dumps(request).encode()))
    monkeypatch.setattr(cli, "load_config", lambda: ProviderConfig())
    monkeypatch.setattr(cli, "make_provider", lambda _: FakeProvider("", crash=True))
    assert cli.main(["run", "--protocol", "local-worker/v1"]) == 30
    captured = capsys.readouterr()
    assert json.loads(captured.out.splitlines()[-1])["status"] == "internal_error"
    assert captured.err == ""


def test_cli_rejects_wrong_protocol_without_model_contact(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", BinaryInput(b"{}"))
    assert cli.main(["run", "--protocol", "future/v9"]) == 20
    captured = capsys.readouterr()
    event = json.loads(captured.out)
    assert event["event"] == "protocol.error"
    assert event["error"]["code"] == "UNSUPPORTED_PROTOCOL"
    assert captured.err == ""


def test_doctor_does_not_emit_project_or_environment_content(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_config", lambda: ProviderConfig())
    assert cli.main(["doctor"]) in {0, 30}
    captured = capsys.readouterr()
    assert "SENSITIVE_OBJECTIVE_TOKEN" not in captured.out
    assert "PATH=" not in captured.out
    assert "diagnostics" in captured.out
