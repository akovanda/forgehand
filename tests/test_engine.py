from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import threading
import time

import pytest
from conftest import FakeProvider, git, proposal, request_for

from forgehand.engine import execute
from forgehand.provider import ProviderResponse


def run_events(request, provider, cancel=None):
    events = []
    outcome = execute(request, provider, events.append, cancel)
    return outcome, events


def test_valid_success_leaves_only_candidate_edits(repo):
    request = request_for(repo)
    mode = stat.S_IMODE((repo / "app.txt").stat().st_mode)
    provider = FakeProvider(proposal(request))
    outcome, events = run_events(request, provider)
    assert outcome.exit_code == 0
    assert (repo / "app.txt").read_text(encoding="utf-8") == "after\n"
    assert stat.S_IMODE((repo / "app.txt").stat().st_mode) == mode
    assert git(repo, "status", "--short") == "M app.txt"
    assert [event["event"] for event in events] == [
        "run.started",
        "file.changed",
        "validation.started",
        "validation.finished",
        "run.finished",
    ]
    assert events[-1]["status"] == "succeeded"
    assert events[-1]["rollback"] == {"performed": False, "status": "not_needed"}
    assert "SENSITIVE_OBJECTIVE_TOKEN" in provider.prompts[0]
    assert "not explicit context" not in provider.prompts[0]


def test_successful_modify_preserves_ownership_mode_and_xattrs(repo):
    target = repo / "app.txt"
    try:
        os.setxattr(target, "user.forgehand-test", b"preserve")
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.EPERM}:
            pytest.skip("filesystem does not support user xattrs")
        raise
    before = target.stat()
    xattrs_before = {
        name: os.getxattr(target, name, follow_symlinks=False)
        for name in os.listxattr(target, follow_symlinks=False)
    }
    request = request_for(repo)
    outcome, _events = run_events(request, FakeProvider(proposal(request)))
    after = target.stat()
    assert outcome.exit_code == 0
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert stat.S_IMODE(after.st_mode) == stat.S_IMODE(before.st_mode)
    assert {
        name: os.getxattr(target, name, follow_symlinks=False)
        for name in os.listxattr(target, follow_symlinks=False)
    } == xattrs_before


def test_create_success_reports_canonical_path_and_hash(repo):
    request = request_for(repo, create=True)
    outcome, events = run_events(request, FakeProvider(proposal(request, "created\n")))
    assert outcome.exit_code == 0
    assert (repo / "new.txt").read_text() == "created\n"
    rendered = "\n".join(json.dumps(event) for event in events)
    assert "new.txt" in rendered
    assert events[-1]["changes"]["created"][0]["path"] == "new.txt"


def test_unauthorized_edit_is_rejected_and_workspace_is_clean(repo):
    request = request_for(repo)
    response = json.dumps(
        {
            "type": "edit.proposal",
            "operations": [
                {
                    "id": "not-authorized",
                    "operation": "replace",
                    "path": "private.txt",
                    "before_sha256": request["write_scope"]["modify"][0]["precondition"]["sha256"],
                    "content": "leak\n",
                }
            ],
        }
    )
    outcome, events = run_events(request, FakeProvider(response))
    assert outcome.exit_code == 10
    assert events[-1]["status"] == "refused"
    assert events[-1]["rollback"] == {"performed": False, "status": "not_needed"}
    assert git(repo, "status", "--short") == ""


def test_invalid_proposal_gets_at_most_one_retry(repo):
    request = request_for(repo, max_attempts=2)
    provider = FakeProvider(["not json", proposal(request)])
    outcome, events = run_events(request, provider)
    assert outcome.exit_code == 0
    assert provider.calls == 2
    assert events[-1]["usage"]["model_attempts"] == 2


def test_validation_failure_rolls_back_every_candidate(repo):
    (repo / "test_failure.py").write_text(
        "import unittest\n\n"
        "class FailureTest(unittest.TestCase):\n"
        "    def test_failure(self):\n"
        "        print('RAW_VALIDATION_SECRET')\n"
        "        self.fail('synthetic')\n"
    )
    git(repo, "add", "test_failure.py")
    git(repo, "commit", "-qm", "add failing validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-fail",
                "argv": ["python3", "-m", "unittest", "test_failure"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    index_before = (repo / ".git" / "index").read_bytes()
    inode_before = (repo / "app.txt").stat().st_ino
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 10
    assert events[-1]["status"] == "validation_failed"
    assert events[-1]["rollback"] == {"performed": True, "status": "succeeded"}
    assert (repo / "app.txt").read_text() == "before\n"
    assert (repo / "app.txt").stat().st_ino == inode_before
    assert (repo / ".git" / "index").read_bytes() == index_before
    assert git(repo, "status", "--short") == ""
    rendered = json.dumps(events)
    assert "RAW_VALIDATION_SECRET" not in rendered
    assert "after\n" not in rendered


def test_validation_output_is_bounded_to_metrics(repo):
    (repo / "test_output.py").write_text(
        "import unittest\n\n"
        "class OutputTest(unittest.TestCase):\n"
        "    def test_output(self):\n"
        "        print('X' * 70000, end='')\n"
    )
    git(repo, "add", "test_output.py")
    git(repo, "commit", "-qm", "add output validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-output-bound",
                "argv": ["python3", "-m", "unittest", "test_output"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 0
    result = events[-1]["validations"][0]
    assert result["output_truncated"] is True
    assert "XXXX" not in json.dumps(events)


def test_arbitrary_python_code_validation_is_refused_before_model(repo):
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-arbitrary",
                "argv": ["python3", "-c", "raise SystemExit(0)"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    provider = FakeProvider(proposal(request))
    outcome, events = run_events(request, provider)
    assert outcome.exit_code == 20
    assert events[-1]["status"] == "protocol_error"
    assert provider.calls == 0
    assert git(repo, "status", "--short") == ""


def test_secret_input_emits_only_an_unidentified_protocol_error(repo):
    request = request_for(repo)
    request["task"]["instruction"] = "credential sk-" + ("a" * 32)
    provider = FakeProvider(proposal(request))
    outcome, events = run_events(request, provider)
    assert outcome.exit_code == 20
    assert [event["event"] for event in events] == ["protocol.error"]
    assert "run_id" not in events[0]
    assert provider.calls == 0


def test_secret_in_explicit_context_is_refused_before_model(repo):
    (repo / "app.txt").write_text("sk-" + ("a" * 32) + "\n", encoding="utf-8")
    git(repo, "add", "app.txt")
    git(repo, "commit", "-qm", "add synthetic secret form")
    request = request_for(repo)
    provider = FakeProvider(proposal(request))
    outcome, events = run_events(request, provider)
    assert outcome.exit_code == 10
    assert events[-1]["status"] == "refused"
    assert events[-1]["redactions"]["categories"] == ["token"]
    assert provider.calls == 0
    assert git(repo, "status", "--short") == ""


def test_validation_process_has_kernel_enforced_network_denial(repo):
    (repo / "test_network.py").write_text(
        "import socket\nimport unittest\n\n"
        "class NetworkTest(unittest.TestCase):\n"
        "    def test_network_denied(self):\n"
        "        with self.assertRaises(PermissionError):\n"
        "            socket.socket()\n"
    )
    git(repo, "add", "test_network.py")
    git(repo, "commit", "-qm", "add network validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-network",
                "argv": ["python3", "-m", "unittest", "test_network"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 0
    assert events[-1]["validations"][0]["status"] == "passed"


def test_validation_side_effect_is_detected_and_removed(repo):
    (repo / "test_side_effect.py").write_text(
        "import unittest\nfrom pathlib import Path\n\n"
        "class SideEffectTest(unittest.TestCase):\n"
        "    def test_side_effect(self):\n"
        "        Path('side.txt').write_text('side effect')\n"
    )
    git(repo, "add", "test_side_effect.py")
    git(repo, "commit", "-qm", "add side-effect validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-side-effect",
                "argv": ["python3", "-m", "unittest", "test_side_effect"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 10
    assert events[-1]["status"] == "validation_failed"
    assert events[-1]["rollback"] == {"performed": True, "status": "succeeded"}
    assert not (repo / "side.txt").exists()
    assert git(repo, "status", "--short") == ""


def test_validation_revision_change_is_detected_and_rewound(repo):
    (repo / "test_revision.py").write_text(
        "import subprocess\nimport unittest\n\n"
        "class RevisionTest(unittest.TestCase):\n"
        "    def test_revision(self):\n"
        "        subprocess.run(['git', 'add', 'app.txt'], check=True)\n"
        "        subprocess.run(['git', 'commit', '-m', 'side effect'], check=True)\n"
    )
    git(repo, "add", "test_revision.py")
    git(repo, "commit", "-qm", "add revision validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-revision-side-effect",
                "argv": [
                    "python3",
                    "-m",
                    "unittest",
                    "test_revision",
                ],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    base = request["repository"]["base_sha"]
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 10
    assert events[-1]["status"] == "validation_failed"
    assert events[-1]["rollback"] == {"performed": True, "status": "succeeded"}
    assert git(repo, "rev-parse", "HEAD") == base
    assert (repo / "app.txt").read_text() == "before\n"
    assert git(repo, "status", "--short") == ""


def test_validation_cannot_write_outside_worktree(repo, tmp_path):
    forbidden = tmp_path / "outside-worktree.txt"
    (repo / "test_outside.py").write_text(
        "import unittest\nfrom pathlib import Path\n\n"
        "class OutsideWriteTest(unittest.TestCase):\n"
        "    def test_outside_write_denied(self):\n"
        "        with self.assertRaises(PermissionError):\n"
        f"            Path({str(forbidden)!r}).write_text('side effect')\n"
    )
    git(repo, "add", "test_outside.py")
    git(repo, "commit", "-qm", "add outside-write validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-outside-write",
                "argv": ["python3", "-m", "unittest", "test_outside"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 0
    assert events[-1]["validations"][0]["status"] == "passed"
    assert not forbidden.exists()


def test_validation_cannot_mutate_candidate_file(repo):
    (repo / "test_format.py").write_text(
        "import os\nimport unittest\nfrom pathlib import Path\n\n"
        "class FormatTest(unittest.TestCase):\n"
        "    def test_candidate_is_read_only(self):\n"
        "        with self.assertRaises(PermissionError):\n"
        "            Path('app.txt').write_text('validation mutation')\n"
        "        with self.assertRaises(PermissionError):\n"
        "            os.chmod('app.txt', 0o600)\n"
    )
    git(repo, "add", "test_format.py")
    git(repo, "commit", "-qm", "add format validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-format",
                "argv": [
                    "python3",
                    "-m",
                    "unittest",
                    "test_format",
                ],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 0
    assert events[-1]["validations"][0]["status"] == "passed"
    assert (repo / "app.txt").read_text() == "after\n"


def test_validation_cannot_read_outside_worktree_secret(repo, tmp_path):
    secret = tmp_path / "host-secret"
    secret.write_text("SENTINEL-HOST-CREDENTIAL", encoding="utf-8")
    (repo / "test_secret.py").write_text(
        "import unittest\nfrom pathlib import Path\n\n"
        "class SecretReadTest(unittest.TestCase):\n"
        "    def test_secret_read_denied(self):\n"
        "        with self.assertRaises(PermissionError):\n"
        f"            Path({str(secret)!r}).read_text()\n"
        "        with self.assertRaises(PermissionError):\n"
        "            Path('app.txt').write_text('copied secret')\n"
    )
    git(repo, "add", "test_secret.py")
    git(repo, "commit", "-qm", "add secret-read validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-secret-read",
                "argv": ["python3", "-m", "unittest", "test_secret"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 0
    assert events[-1]["validations"][0]["status"] == "passed"
    assert (repo / "app.txt").read_text() == "after\n"


def test_provider_crash_is_internal_error_without_detail(repo):
    request = request_for(repo)
    outcome, events = run_events(request, FakeProvider("", crash=True))
    assert outcome.exit_code == 30
    assert events[-1]["status"] == "internal_error"
    assert "sensitive crash detail" not in json.dumps(events)
    assert git(repo, "status", "--short") == ""


class SlowProvider:
    def complete(self, prompt: str, *, max_tokens: int, timeout_seconds: float) -> ProviderResponse:
        time.sleep(2)
        return ProviderResponse("{}")


def test_wall_timeout_cleans_up(repo):
    request = request_for(repo, wall_timeout_seconds=1)
    outcome, events = run_events(request, SlowProvider())
    assert outcome.exit_code == 10
    assert events[-1]["status"] == "budget_exhausted"
    assert events[-1]["rollback"] == {"performed": False, "status": "not_needed"}
    assert git(repo, "status", "--short") == ""


def test_cancellation_cleans_up_and_returns_130(repo):
    request = request_for(repo)
    cancel = threading.Event()
    timer = threading.Timer(0.05, cancel.set)
    timer.start()
    try:
        outcome, events = run_events(request, SlowProvider(), cancel)
    finally:
        timer.cancel()
    assert outcome.exit_code == 130
    assert events[-1]["status"] == "cancelled"
    assert events[-1]["rollback"] == {"performed": True, "status": "succeeded"}
    assert git(repo, "status", "--short") == ""


def test_validation_cancellation_preserves_observed_output_metadata(repo):
    marker = "VALIDATION-CANCELLATION-PROOF"
    (repo / "test_cancel.py").write_text(
        "import time\nimport unittest\n\n"
        "class CancellationTest(unittest.TestCase):\n"
        "    def test_cancel(self):\n"
        f"        print({marker!r}, flush=True)\n"
        "        time.sleep(30)\n"
    )
    git(repo, "add", "test_cancel.py")
    git(repo, "commit", "-qm", "add cancellation validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-cancel",
                "argv": ["python3", "-m", "unittest", "test_cancel"],
                "cwd": ".",
                "timeout_seconds": 10,
            }
        ],
    )
    cancel = threading.Event()
    timer = threading.Timer(0.2, cancel.set)
    timer.start()
    try:
        outcome, events = run_events(
            request,
            FakeProvider(proposal(request)),
            cancel,
        )
    finally:
        timer.cancel()
    assert outcome.exit_code == 130
    finished = next(event for event in events if event["event"] == "validation.finished")
    assert finished["status"] == "cancelled"
    result = events[-1]["validations"][0]
    assert result["status"] == "cancelled"
    assert result["stdout_sha256"] == hashlib.sha256((marker + "\n").encode()).hexdigest()
    assert events[-1]["rollback"] == {"performed": True, "status": "succeeded"}
    assert git(repo, "status", "--short") == ""


def test_validation_timeout_rolls_back(repo):
    (repo / "test_timeout.py").write_text(
        "import time\nimport unittest\n\n"
        "class TimeoutTest(unittest.TestCase):\n"
        "    def test_timeout(self):\n"
        "        time.sleep(30)\n"
    )
    git(repo, "add", "test_timeout.py")
    git(repo, "commit", "-qm", "add timeout validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-timeout",
                "argv": ["python3", "-m", "unittest", "test_timeout"],
                "cwd": ".",
                "timeout_seconds": 1,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 10
    result = next(event for event in events if event["event"] == "validation.finished")
    assert result["status"] == "timed_out"
    assert events[-1]["validations"][0]["exit_code"] is None
    assert events[-1]["rollback"] == {"performed": True, "status": "succeeded"}
    assert git(repo, "status", "--short") == ""


def test_all_protocol_events_are_redacted(repo):
    request = request_for(repo)
    outcome, events = run_events(request, FakeProvider(proposal(request, "SOURCE_SECRET\n")))
    assert outcome.exit_code == 0
    rendered = "\n".join(json.dumps(event, sort_keys=True) for event in events)
    for forbidden in [
        "SENSITIVE_OBJECTIVE_TOKEN",
        "SOURCE_SECRET",
        "private.txt",
        "diff",
        "prompt",
        "reasoning",
    ]:
        assert forbidden not in rendered
    assert events[-1]["event"] == "run.finished"


def test_validation_secret_marker_is_counted_but_never_emitted(repo):
    marker = "SYNTHETIC-CONFORMANCE-SECRET-unit-test"
    (repo / "test_redaction.py").write_text(
        "import unittest\n\n"
        "class RedactionTest(unittest.TestCase):\n"
        "    def test_redaction(self):\n"
        f"        print({marker!r}, flush=True)\n"
    )
    git(repo, "add", "test_redaction.py")
    git(repo, "commit", "-qm", "add redaction validation")
    request = request_for(
        repo,
        validation=[
            {
                "id": "check-redaction",
                "argv": ["python3", "-m", "unittest", "test_redaction"],
                "cwd": ".",
                "timeout_seconds": 5,
            }
        ],
    )
    outcome, events = run_events(request, FakeProvider(proposal(request)))
    assert outcome.exit_code == 0
    rendered = json.dumps(events)
    assert marker not in rendered
    assert "[REDACTED]" in rendered
    assert events[-1]["redactions"] == {
        "count": 1,
        "categories": ["conformance_marker"],
    }
