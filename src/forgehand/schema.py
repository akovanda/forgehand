"""Strict canonical schemas for the public protocol and private edit proposal."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, NoReturn

from .errors import RequestError
from .privacy import value_contains_sensitive_input

PROTOCOL = "local-worker/v1"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
MAX_REQUEST_BYTES = 1_048_576
MAX_ID_LENGTH = 128
MAX_CONTEXT_BYTES = 4_194_304
MAX_EDIT_BYTES = 10_485_760
MAX_OUTPUT_TOKENS = 4_096
MAX_ACCEPTANCE_CRITERIA = 64
MAX_CONTEXT_FILES = 4_096
MAX_ALLOWED_CHANGES = 4_096
MAX_VALIDATION_CHECKS = 128

FIXED_PRIVACY = {
    "mode": "local_only",
    "network": "provider_loopback_only",
    "remote_endpoints": "deny",
    "telemetry": "deny",
    "secret_inputs": "reject",
    "protocol_output": "metadata_only",
}
ALLOWED_VALIDATION_EXECUTABLES = ("python3",)
CAPABILITY_LIMITS = {
    "max_request_bytes": MAX_REQUEST_BYTES,
    "max_context_files": 128,
    "max_write_paths": 32,
    "max_validation_commands": 8,
    "max_argv_items": 32,
    "max_wall_time_ms": 300_000,
    "max_validation_timeout_ms": 120_000,
    "max_files_changed": 32,
    "max_bytes_written": MAX_EDIT_BYTES,
    "max_events": 2_048,
    "max_event_bytes": 65_536,
}


def _fail(message: str) -> NoReturn:
    raise RequestError(message)


def _object(
    value: Any,
    where: str,
    fields: set[str],
    required: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{where} must be an object")
    unknown = set(value) - fields
    missing = (required if required is not None else fields) - set(value)
    if unknown:
        _fail(f"{where} has unknown fields")
    if missing:
        _fail(f"{where} has missing fields")
    return value


def _string(
    value: Any,
    where: str,
    *,
    nonempty: bool = True,
    max_length: int,
    forbid_controls: bool = False,
) -> str:
    if not isinstance(value, str):
        _fail(f"{where} must be a string")
    if nonempty and not value:
        _fail(f"{where} must not be empty")
    if len(value) > max_length:
        _fail(f"{where} is too long")
    if "\x00" in value:
        _fail(f"{where} contains a NUL")
    if forbid_controls and any(ord(character) < 32 or ord(character) == 127 for character in value):
        _fail(f"{where} contains a control character")
    return value


def _identifier(value: Any, where: str) -> str:
    return _string(
        value,
        where,
        max_length=MAX_ID_LENGTH,
        forbid_controls=True,
    )


def _integer(value: Any, where: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(f"{where} must be an integer")
    if not minimum <= value <= maximum:
        _fail(f"{where} is out of range")
    return value


def _sha(value: Any, where: str, *, git: bool = False) -> str:
    text = _string(value, where, max_length=64)
    pattern = GIT_SHA_RE if git else SHA256_RE
    if not pattern.fullmatch(text):
        _fail(f"{where} must be a lowercase full hash")
    return text


def relative_path(value: Any, where: str, *, allow_dot: bool = False) -> str:
    text = _string(
        value,
        where,
        max_length=4_096,
        forbid_controls=True,
    )
    path = PurePosixPath(text)
    if path.is_absolute() or any(part in ("", "..") for part in path.parts):
        _fail(f"{where} is not a contained relative path")
    if any(part.casefold() == ".git" for part in path.parts):
        _fail(f"{where} targets Git metadata")
    normalized = path.as_posix()
    if normalized == "." and not allow_dot:
        _fail(f"{where} must name a file")
    if normalized != text and not (allow_dot and text == "."):
        _fail(f"{where} is not normalized")
    return normalized


def strict_json_loads(raw: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise RequestError("duplicate JSON object key")
            if "\x00" in key:
                raise RequestError("JSON object key contains a NUL")
            result[key] = value
        return result

    def constant(_: str) -> NoReturn:
        raise RequestError("non-finite JSON number")

    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except RequestError:
        raise
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise RequestError("invalid JSON") from exc

    def validate_strings(child: Any) -> None:
        if isinstance(child, str):
            if "\x00" in child or any("\ud800" <= character <= "\udfff" for character in child):
                raise RequestError("JSON string is not valid I-JSON")
        elif isinstance(child, dict):
            for key, value in child.items():
                validate_strings(key)
                validate_strings(value)
        elif isinstance(child, list):
            for value in child:
                validate_strings(value)

    validate_strings(value)
    return value


@dataclass(frozen=True)
class Task:
    objective: str
    acceptance_criteria: tuple[str, ...]


@dataclass(frozen=True)
class Workspace:
    id: str
    root: Path
    base_revision: str
    require_clean: bool


@dataclass(frozen=True)
class ContextFile:
    id: str
    path: str
    sha256: str


@dataclass(frozen=True)
class Context:
    files: tuple[ContextFile, ...]
    max_bytes: int


@dataclass(frozen=True)
class AllowedChange:
    id: str
    operation: str
    path: str
    before_sha256: str | None


@dataclass(frozen=True)
class ValidationCheck:
    id: str
    argv: tuple[str, ...]
    cwd: str
    timeout_ms: int

    @property
    def timeout_seconds(self) -> float:
        return self.timeout_ms / 1_000


@dataclass(frozen=True)
class Limits:
    max_attempts: int
    max_output_tokens: int
    wall_time_ms: int
    max_files_changed: int
    max_bytes_written: int
    max_events: int
    max_event_bytes: int

    @property
    def wall_timeout_seconds(self) -> float:
        return self.wall_time_ms / 1_000


@dataclass(frozen=True)
class Privacy:
    mode: str
    network: str
    remote_endpoints: str
    telemetry: str
    secret_inputs: str
    protocol_output: str


@dataclass(frozen=True)
class RunRequest:
    protocol: str
    request_id: str
    run_id: str
    task: Task
    workspace: Workspace
    context: Context
    allowed_changes: tuple[AllowedChange, ...]
    validation: tuple[ValidationCheck, ...]
    limits: Limits
    privacy: Privacy


def _parse_task(raw: Any) -> Task:
    task = _object(raw, "task", {"instruction", "acceptance_criteria"})
    instruction = _string(task["instruction"], "task.instruction", max_length=16_384)
    criteria_raw = task["acceptance_criteria"]
    if (
        not isinstance(criteria_raw, list)
        or not criteria_raw
        or len(criteria_raw) > MAX_ACCEPTANCE_CRITERIA
    ):
        _fail("task.acceptance_criteria must be a bounded nonempty array")
    identifiers: set[str] = set()
    descriptions: list[str] = []
    for index, raw_criterion in enumerate(criteria_raw):
        criterion = _object(
            raw_criterion,
            f"task.acceptance_criteria[{index}]",
            {"id", "description"},
        )
        identifier = _identifier(criterion["id"], "acceptance criterion id")
        if identifier in identifiers:
            _fail("acceptance criterion ids must be unique")
        identifiers.add(identifier)
        descriptions.append(
            _string(
                criterion["description"],
                "acceptance criterion description",
                max_length=4_096,
            )
        )
    return Task(instruction, tuple(descriptions))


def _parse_workspace(raw: Any, request_id: str) -> Workspace:
    repository = _object(
        raw,
        "repository",
        {"kind", "worktree", "base_sha", "isolated", "require_clean"},
    )
    if (
        repository["kind"] != "git"
        or repository["isolated"] is not True
        or repository["require_clean"] is not True
    ):
        _fail("repository must be an isolated clean Git worktree")
    root_text = _string(
        repository["worktree"],
        "repository.worktree",
        max_length=4_096,
        forbid_controls=True,
    )
    if (
        root_text == "/"
        or not os.path.isabs(root_text)
        or os.path.normpath(root_text) != root_text
        or root_text.endswith("/")
    ):
        _fail("repository.worktree must be an absolute normalized non-root path")
    return Workspace(
        request_id,
        Path(root_text),
        _sha(repository["base_sha"], "repository.base_sha", git=True),
        True,
    )


def _parse_context(raw: Any) -> Context:
    if not isinstance(raw, list) or len(raw) > MAX_CONTEXT_FILES:
        _fail("context_files must be a bounded array")
    files: list[ContextFile] = []
    paths: set[str] = set()
    for index, raw_file in enumerate(raw):
        item = _object(
            raw_file,
            f"context_files[{index}]",
            {"path", "sha256", "purpose"},
            {"path", "sha256"},
        )
        path = relative_path(item["path"], "context file path")
        if path in paths:
            _fail("context paths must be unique")
        paths.add(path)
        if "purpose" in item:
            _string(item["purpose"], "context purpose", max_length=512)
        files.append(ContextFile(f"context-{index}", path, _sha(item["sha256"], "context sha256")))
    return Context(tuple(files), MAX_CONTEXT_BYTES)


def _ambiguous_paths(paths: set[str]) -> bool:
    folded = {path.casefold() for path in paths}
    if len(folded) != len(paths):
        return True
    ordered = sorted(folded)
    return any(
        other.startswith(path + "/")
        for index, path in enumerate(ordered)
        for other in ordered[index + 1 :]
    )


def _parse_write_scope(raw: Any, context_paths: set[str]) -> tuple[AllowedChange, ...]:
    scope = _object(raw, "write_scope", {"create", "modify"})
    create_raw = scope["create"]
    modify_raw = scope["modify"]
    if not isinstance(create_raw, list) or not isinstance(modify_raw, list):
        _fail("write_scope lists must be arrays")
    if not create_raw and not modify_raw:
        _fail("write_scope must authorize at least one path")
    if len(create_raw) > MAX_ALLOWED_CHANGES or len(modify_raw) > MAX_ALLOWED_CHANGES:
        _fail("write_scope exceeds the schema bound")
    changes: list[AllowedChange] = []
    paths: set[str] = set()
    for raw_change in create_raw:
        item = _object(raw_change, "write_scope.create item", {"path", "precondition"})
        precondition = _object(item["precondition"], "create precondition", {"state"})
        if precondition["state"] != "absent":
            _fail("create precondition must require absent state")
        path = relative_path(item["path"], "create path")
        if path in paths:
            _fail("write paths must be unique")
        paths.add(path)
        changes.append(AllowedChange(f"change-{len(changes)}", "create", path, None))
    for raw_change in modify_raw:
        item = _object(raw_change, "write_scope.modify item", {"path", "precondition"})
        precondition = _object(item["precondition"], "modify precondition", {"sha256"})
        path = relative_path(item["path"], "modify path")
        if path in paths:
            _fail("write paths must be unique")
        if path not in context_paths:
            _fail("a modify target must also be explicit context")
        paths.add(path)
        changes.append(
            AllowedChange(
                f"change-{len(changes)}",
                "modify",
                path,
                _sha(precondition["sha256"], "modify precondition sha256"),
            )
        )
    if _ambiguous_paths(paths):
        _fail("write paths contain a case or parent/child ambiguity")
    return tuple(changes)


def _parse_validations(raw: Any) -> tuple[ValidationCheck, ...]:
    if not isinstance(raw, list) or not raw or len(raw) > MAX_VALIDATION_CHECKS:
        _fail("validations must be a bounded nonempty array")
    checks: list[ValidationCheck] = []
    identifiers: set[str] = set()
    for index, raw_check in enumerate(raw):
        item = _object(
            raw_check,
            f"validations[{index}]",
            {"id", "argv", "cwd", "timeout_ms"},
        )
        identifier = _identifier(item["id"], "validation id")
        if identifier in identifiers:
            _fail("validation ids must be unique")
        identifiers.add(identifier)
        argv_raw = item["argv"]
        if not isinstance(argv_raw, list) or not argv_raw or len(argv_raw) > 256:
            _fail("validation argv must be a bounded nonempty array")
        argv = tuple(
            _string(
                argument,
                "validation argument",
                max_length=4_096,
                forbid_controls=True,
            )
            for argument in argv_raw
        )
        checks.append(
            ValidationCheck(
                identifier,
                argv,
                relative_path(item["cwd"], "validation cwd", allow_dot=True),
                _integer(item["timeout_ms"], "validation timeout", 100, 3_600_000),
            )
        )
    return tuple(checks)


def _parse_limits(raw: Any) -> Limits:
    budgets = _object(
        raw,
        "budgets",
        {
            "wall_time_ms",
            "max_files_changed",
            "max_bytes_written",
            "max_events",
            "max_event_bytes",
        },
    )
    return Limits(
        max_attempts=2,
        max_output_tokens=MAX_OUTPUT_TOKENS,
        wall_time_ms=_integer(budgets["wall_time_ms"], "wall time", 100, 3_600_000),
        max_files_changed=_integer(budgets["max_files_changed"], "max files changed", 1, 4_096),
        max_bytes_written=_integer(
            budgets["max_bytes_written"], "max bytes written", 1, 1_073_741_824
        ),
        max_events=_integer(budgets["max_events"], "max events", 2, 100_000),
        max_event_bytes=_integer(budgets["max_event_bytes"], "max event bytes", 256, 1_048_576),
    )


def _parse_privacy(raw: Any) -> Privacy:
    privacy = _object(raw, "privacy", set(FIXED_PRIVACY))
    if privacy != FIXED_PRIVACY:
        _fail("privacy must exactly match the fixed v1 policy")
    return Privacy(**privacy)


def parse_request(value: Any) -> RunRequest:
    if value_contains_sensitive_input(value):
        _fail("request contains a forbidden secret form")
    root = _object(
        value,
        "request",
        {
            "protocol",
            "request_id",
            "run_id",
            "task",
            "repository",
            "context_files",
            "write_scope",
            "validations",
            "budgets",
            "atomicity",
            "privacy",
        },
    )
    if root["protocol"] != PROTOCOL:
        _fail("unsupported protocol")
    request_id = _identifier(root["request_id"], "request_id")
    run_id = _identifier(root["run_id"], "run_id")
    task = _parse_task(root["task"])
    workspace = _parse_workspace(root["repository"], request_id)
    context = _parse_context(root["context_files"])
    changes = _parse_write_scope(
        root["write_scope"],
        {item.path for item in context.files},
    )
    validations = _parse_validations(root["validations"])
    limits = _parse_limits(root["budgets"])
    atomicity = _object(
        root["atomicity"],
        "atomicity",
        {"mode", "rollback_on_failure"},
    )
    if atomicity != {"mode": "all_or_nothing", "rollback_on_failure": True}:
        _fail("atomicity must require all-or-nothing rollback")
    privacy = _parse_privacy(root["privacy"])
    return RunRequest(
        PROTOCOL,
        request_id,
        run_id,
        task,
        workspace,
        context,
        changes,
        validations,
        limits,
        privacy,
    )


@dataclass(frozen=True)
class EditOperation:
    id: str
    operation: str
    path: str
    before_sha256: str | None
    content: str


def parse_proposal(text: str) -> tuple[EditOperation, ...]:
    value = strict_json_loads(text)
    root = _object(value, "proposal", {"type", "operations"})
    if root["type"] != "edit.proposal":
        _fail("invalid proposal type")
    raw_operations = root["operations"]
    if (
        not isinstance(raw_operations, list)
        or not raw_operations
        or len(raw_operations) > MAX_ALLOWED_CHANGES
    ):
        _fail("proposal operations must be a nonempty bounded array")
    operations: list[EditOperation] = []
    ids: set[str] = set()
    paths: set[str] = set()
    total_content_bytes = 0
    for index, raw in enumerate(raw_operations):
        item = _object(
            raw,
            f"proposal.operations[{index}]",
            {"id", "operation", "path", "before_sha256", "content"},
        )
        operation = _string(item["operation"], "proposal operation", max_length=16)
        if operation not in {"create", "replace"}:
            _fail("proposal operation must be create or replace")
        edit_id = _identifier(item["id"], "proposal operation id")
        path = relative_path(item["path"], "proposal path")
        before_raw = item["before_sha256"]
        if operation == "create":
            if before_raw is not None:
                _fail("create proposal precondition must be null")
            before = None
        else:
            before = _sha(before_raw, "proposal before_sha256")
        content = _string(
            item["content"],
            "proposal content",
            nonempty=False,
            max_length=MAX_CONTEXT_BYTES,
        )
        total_content_bytes += len(content.encode("utf-8"))
        if total_content_bytes > MAX_EDIT_BYTES:
            _fail("proposal content exceeds the combined limit")
        if edit_id in ids or path in paths:
            _fail("duplicate proposal id or path")
        ids.add(edit_id)
        paths.add(path)
        operations.append(EditOperation(edit_id, operation, path, before, content))
    return tuple(operations)
