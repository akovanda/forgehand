from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import git, request_for

from forgehand.errors import PolicyError, WorkspaceError
from forgehand.schema import parse_request
from forgehand.workspace import assert_workspace_ready, load_context, validate_allowed_changes


def test_dirty_workspace_is_rejected(repo):
    (repo / "app.txt").write_text("dirty\n", encoding="utf-8")
    with pytest.raises(WorkspaceError):
        assert_workspace_ready(parse_request(request_for(repo)))


def test_base_revision_mismatch_is_rejected(repo):
    request = request_for(repo)
    request["repository"]["base_sha"] = "0" * 40
    with pytest.raises(WorkspaceError):
        assert_workspace_ready(parse_request(request))


def test_context_hash_mismatch_is_rejected(repo):
    request = request_for(repo)
    request["context_files"][0]["sha256"] = "0" * 64
    parsed = parse_request(request)
    root = assert_workspace_ready(parsed)
    with pytest.raises(WorkspaceError):
        load_context(parsed, root)


def test_allowed_hash_mismatch_is_rejected(repo):
    request = request_for(repo)
    wrong = "0" * 64
    request["context_files"][0]["sha256"] = wrong
    request["write_scope"]["modify"][0]["precondition"]["sha256"] = wrong
    parsed = parse_request(request)
    root = assert_workspace_ready(parsed)
    with pytest.raises(WorkspaceError):
        load_context(parsed, root)


def test_symlink_context_is_rejected(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.name", "Synthetic User")
    git(root, "config", "user.email", "synthetic@example.invalid")
    (root / "real.txt").write_text("content\n", encoding="utf-8")
    os.symlink("real.txt", root / "app.txt")
    git(root, "add", ".")
    git(root, "commit", "-qm", "baseline")
    request = request_for(root)
    parsed = parse_request(request)
    workspace = assert_workspace_ready(parsed)
    with pytest.raises(WorkspaceError):
        load_context(parsed, workspace)


def test_create_target_must_be_absent(repo):
    request = request_for(repo, create=True)
    (repo / "new.txt").write_text("exists\n", encoding="utf-8")
    git(repo, "add", "new.txt")
    git(repo, "commit", "-qm", "add target")
    request["repository"]["base_sha"] = git(repo, "rev-parse", "HEAD")
    parsed = parse_request(request)
    root = assert_workspace_ready(parsed)
    load_context(parsed, root)
    with pytest.raises(WorkspaceError):
        validate_allowed_changes(parsed, root)


def test_ignored_create_target_is_rejected(repo):
    (repo / ".gitignore").write_text("generated.txt\n", encoding="utf-8")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-qm", "ignore generated")
    request = request_for(repo, create=True)
    request["write_scope"]["create"][0]["path"] = "generated.txt"
    parsed = parse_request(request)
    root = assert_workspace_ready(parsed)
    load_context(parsed, root)
    with pytest.raises(WorkspaceError):
        validate_allowed_changes(parsed, root)


def test_binary_context_is_rejected(repo):
    (repo / "app.txt").write_bytes(b"text\x00binary")
    git(repo, "add", "app.txt")
    git(repo, "commit", "-qm", "binary fixture")
    request = request_for(repo)
    parsed = parse_request(request)
    root = assert_workspace_ready(parsed)
    with pytest.raises(PolicyError):
        load_context(parsed, root)


def test_create_inside_nested_git_repository_is_rejected(repo):
    nested = repo / "nested"
    nested.mkdir()
    git(nested, "init", "-q")
    git(nested, "config", "user.name", "Synthetic User")
    git(nested, "config", "user.email", "synthetic@example.invalid")
    (nested / "tracked.txt").write_text("nested\n", encoding="utf-8")
    git(nested, "add", "tracked.txt")
    git(nested, "commit", "-qm", "nested baseline")
    git(repo, "add", "nested")
    git(repo, "commit", "-qm", "add synthetic gitlink")
    request = request_for(repo, create=True)
    request["write_scope"]["create"][0]["path"] = "nested/generated.txt"
    parsed = parse_request(request)
    with pytest.raises(WorkspaceError):
        validate_allowed_changes(parsed, repo)


def test_repository_configured_fsmonitor_hook_is_not_invoked(repo, tmp_path):
    marker = tmp_path / "fsmonitor-invoked"
    hook = repo / "synthetic-fsmonitor"
    hook.write_text(
        f"#!/bin/sh\nprintf invoked > {str(marker)!r}\nprintf '2\\nsynthetic-clock\\n'\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)
    git(repo, "add", "synthetic-fsmonitor")
    git(repo, "commit", "-qm", "add synthetic fsmonitor")
    git(repo, "config", "core.fsmonitor", str(hook))
    request = request_for(repo)
    assert assert_workspace_ready(parse_request(request)) == repo
    assert not marker.exists()
