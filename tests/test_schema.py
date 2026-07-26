from __future__ import annotations

import copy

import pytest
from conftest import request_for

from forgehand.errors import RequestError
from forgehand.schema import parse_request, strict_json_loads


def test_valid_request_is_parsed(repo):
    request = parse_request(request_for(repo))
    assert request.protocol == "local-worker/v1"
    assert request.workspace.root == repo
    assert request.allowed_changes[0].path == "app.txt"


@pytest.mark.parametrize(
    ("location", "field"),
    [
        ((), "surprise"),
        (("task",), "surprise"),
        (("repository",), "surprise"),
        (("write_scope",), "surprise"),
        (("budgets",), "surprise"),
        (("atomicity",), "surprise"),
        (("privacy",), "surprise"),
    ],
)
def test_unknown_fields_are_rejected_everywhere(repo, location, field):
    value = copy.deepcopy(request_for(repo))
    target = value
    for part in location:
        target = target[part]
    target[field] = True
    with pytest.raises(RequestError):
        parse_request(value)


def test_duplicate_json_keys_and_nonfinite_numbers_are_rejected():
    with pytest.raises(RequestError):
        strict_json_loads('{"run_id":"a","run_id":"b"}')
    with pytest.raises(RequestError):
        strict_json_loads('{"number":NaN}')
    with pytest.raises(RequestError):
        strict_json_loads('{"nested":{"value":"\\u0000"}}')
    with pytest.raises(RequestError):
        strict_json_loads('{"value":"\\ud800"}')


@pytest.mark.parametrize(
    "path",
    [
        "../escape",
        "/absolute",
        "a/../../escape",
        ".git/config",
        "nested/.git/config",
        "nested/.GIT/config",
    ],
)
def test_traversal_and_special_paths_are_rejected(repo, path):
    value = request_for(repo, create=True)
    value["write_scope"]["create"][0]["path"] = path
    with pytest.raises(RequestError):
        parse_request(value)


def test_modify_must_be_explicit_context(repo):
    value = request_for(repo)
    value["write_scope"]["modify"][0]["path"] = "private.txt"
    with pytest.raises(RequestError):
        parse_request(value)


def test_case_folded_parent_child_write_paths_are_rejected(repo):
    value = request_for(repo, create=True)
    value["write_scope"]["create"] = [
        {"path": "dir", "precondition": {"state": "absent"}},
        {"path": "Dir/file.txt", "precondition": {"state": "absent"}},
    ]
    value["budgets"]["max_files_changed"] = 2
    with pytest.raises(RequestError):
        parse_request(value)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("network", "internet"),
        ("remote_endpoints", "allow"),
        ("protocol_output", "content"),
    ],
)
def test_privacy_policy_is_mandatory(repo, field, value):
    request = request_for(repo)
    request["privacy"][field] = value
    with pytest.raises(RequestError):
        parse_request(request)


def test_known_secret_form_is_rejected_during_phase_one(repo):
    request = request_for(repo)
    request["task"]["instruction"] = "Do not accept sk-" + ("a" * 32)
    with pytest.raises(RequestError):
        parse_request(request)
