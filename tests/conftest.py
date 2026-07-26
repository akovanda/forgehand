from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

PROJECT_ROOT = Path(__file__).parents[1]
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from forgehand.provider import ProviderResponse  # noqa: E402


def digest(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode()
    return hashlib.sha256(value).hexdigest()


def git(root: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    result = subprocess.run(
        ["git", *args],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.name", "Synthetic User")
    git(root, "config", "user.email", "synthetic@example.invalid")
    (root / "app.txt").write_text("before\n", encoding="utf-8")
    (root / "private.txt").write_text("not explicit context\n", encoding="utf-8")
    (root / "test_smoke.py").write_text(
        "import unittest\n\n"
        "class SmokeTest(unittest.TestCase):\n"
        "    def test_smoke(self):\n"
        "        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    git(root, "add", ".")
    git(root, "commit", "-qm", "synthetic baseline")
    return root


def request_for(
    root: Path,
    *,
    create: bool = False,
    validation: list[dict[str, Any]] | None = None,
    max_attempts: int = 1,
    wall_timeout_seconds: int = 20,
) -> dict[str, Any]:
    revision = git(root, "rev-parse", "HEAD")
    context = (root / "app.txt").read_bytes()
    if create:
        create_scope = [{"path": "new.txt", "precondition": {"state": "absent"}}]
        modify_scope = []
    else:
        create_scope = []
        modify_scope = [
            {
                "path": "app.txt",
                "precondition": {"sha256": digest(context)},
            }
        ]
    checks = []
    for check in validation or [
        {
            "id": "check-default",
            "argv": ["python3", "-m", "unittest"],
            "cwd": ".",
            "timeout_ms": 5_000,
        }
    ]:
        normalized = dict(check)
        if "timeout_seconds" in normalized:
            normalized["timeout_ms"] = normalized.pop("timeout_seconds") * 1_000
        checks.append(normalized)
    return {
        "protocol": "local-worker/v1",
        "request_id": "request-synthetic-1",
        "run_id": "run-synthetic-1",
        "task": {
            "instruction": "SENSITIVE_OBJECTIVE_TOKEN",
            "acceptance_criteria": [
                {
                    "id": "criterion-1",
                    "description": "produce the requested synthetic result",
                }
            ],
        },
        "repository": {
            "kind": "git",
            "worktree": str(root),
            "base_sha": revision,
            "isolated": True,
            "require_clean": True,
        },
        "context_files": [{"path": "app.txt", "sha256": digest(context)}],
        "write_scope": {"create": create_scope, "modify": modify_scope},
        "validations": checks,
        "budgets": {
            "wall_time_ms": wall_timeout_seconds * 1_000,
            "max_files_changed": 1,
            "max_bytes_written": 4_096,
            "max_events": 64,
            "max_event_bytes": 8_192,
        },
        "atomicity": {
            "mode": "all_or_nothing",
            "rollback_on_failure": True,
        },
        "privacy": {
            "mode": "local_only",
            "network": "provider_loopback_only",
            "remote_endpoints": "deny",
            "telemetry": "deny",
            "secret_inputs": "reject",
            "protocol_output": "metadata_only",
        },
    }


class FakeProvider:
    def __init__(self, responses: str | list[str], *, crash: bool = False) -> None:
        self.responses = [responses] if isinstance(responses, str) else list(responses)
        self.crash = crash
        self.prompts: list[str] = []
        self.calls = 0

    def complete(self, prompt: str, *, max_tokens: int, timeout_seconds: float) -> ProviderResponse:
        self.prompts.append(prompt)
        self.calls += 1
        if self.crash:
            raise RuntimeError("sensitive crash detail")
        return ProviderResponse(self.responses.pop(0), 10, 12, 1)


def proposal(request: dict[str, Any], content: str = "after\n") -> str:
    if request["write_scope"]["create"]:
        change = request["write_scope"]["create"][0]
        operation = "create"
        before = None
    else:
        change = request["write_scope"]["modify"][0]
        operation = "replace"
        before = change["precondition"]["sha256"]
    return json.dumps(
        {
            "type": "edit.proposal",
            "operations": [
                {
                    "id": "change-0",
                    "operation": operation,
                    "path": change["path"],
                    "before_sha256": before,
                    "content": content,
                }
            ],
        }
    )
