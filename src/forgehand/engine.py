"""Canonical ``local-worker/v1`` execution state machine."""

from __future__ import annotations

import json
import queue
import stat
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .errors import (
    BudgetError,
    Cancelled,
    CapabilityError,
    ForgehandError,
    InternalError,
    PolicyError,
    ProposalFailure,
    ProviderFailure,
    RequestError,
    SafetyViolation,
    ValidationFailure,
    WorkerTimeout,
)
from .privacy import sensitive_counts
from .provider import Provider, ProviderResponse
from .schema import (
    ALLOWED_VALIDATION_EXECUTABLES,
    CAPABILITY_LIMITS,
    PROTOCOL,
    EditOperation,
    RunRequest,
    parse_proposal,
    parse_request,
)
from .validation import (
    ValidationResult,
    filesystem_isolation_supported,
    network_isolation_supported,
    run_check,
    validation_argv_allowed,
)
from .workspace import (
    ContextDocument,
    RollbackCheckpoint,
    apply_operations,
    assert_workspace_ready,
    authorize_proposal,
    capture_rollback_files,
    load_context,
    rollback,
    sha256_bytes,
    validate_allowed_changes,
    verify_revision,
    verify_scope,
)

Emit = Callable[[dict[str, Any]], None]


@dataclass(frozen=True)
class RunOutcome:
    exit_code: int
    status: str
    failure_kind: str | None
    rolled_back: bool


class EventEmitter:
    def __init__(
        self,
        sink: Emit,
        *,
        run_id: str | None = None,
        max_events: int = CAPABILITY_LIMITS["max_events"],
        max_event_bytes: int = CAPABILITY_LIMITS["max_event_bytes"],
    ) -> None:
        self.sink = sink
        self.run_id = run_id
        self.max_events = max_events
        self.max_event_bytes = max_event_bytes
        self.count = 0

    def emit(self, event_name: str, *, reserve_terminal: bool = False, **fields: Any) -> None:
        if self.count + (1 if reserve_terminal else 0) >= self.max_events:
            raise BudgetError("event count budget exhausted")
        event: dict[str, Any] = {
            "protocol": PROTOCOL,
            "event": event_name,
            "event_id": f"event-{self.count}",
            "sequence": self.count,
        }
        if self.run_id is not None:
            event["run_id"] = self.run_id
        event.update(fields)
        encoded = json.dumps(
            event,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        if len(encoded) > self.max_event_bytes:
            raise BudgetError("event byte budget exhausted")
        self.sink(event)
        self.count += 1


def protocol_error_event(emit: Emit, code: str = "INVALID_REQUEST") -> None:
    EventEmitter(emit).emit(
        "protocol.error",
        error={
            "code": code,
            "message": "The input is not a valid local-worker/v1 request.",
            "retryable": False,
        },
    )


def _prompt(request: RunRequest, context: tuple[ContextDocument, ...]) -> str:
    allowed = [
        {
            "id": change.id,
            "operation": "create" if change.operation == "create" else "replace",
            "path": change.path,
            "before_sha256": change.before_sha256,
        }
        for change in request.allowed_changes
    ]
    value = {
        "instruction": (
            "Return exactly one JSON object and no markdown. "
            "Use only authorized operations. The exact object schema is "
            '{"type":"edit.proposal","operations":[{"id":string,'
            '"operation":"create"|"replace","path":string,'
            '"before_sha256":null|lowercase_sha256,"content":string}]}.'
        ),
        "task": {
            "instruction": request.task.objective,
            "acceptance_criteria": list(request.task.acceptance_criteria),
        },
        "authorized_operations": allowed,
        "context": [
            {
                "id": document.spec.id,
                "path": document.spec.path,
                "sha256": document.spec.sha256,
                "content": document.content,
            }
            for document in context
        ],
    }
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _provider_call(
    provider: Provider,
    prompt: str,
    max_tokens: int,
    timeout_seconds: float,
    cancel_event: threading.Event,
) -> ProviderResponse:
    results: queue.SimpleQueue[tuple[bool, object]] = queue.SimpleQueue()

    def call() -> None:
        try:
            response = provider.complete(
                prompt,
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001 - provider is an isolation boundary
            results.put((False, exc))
        else:
            results.put((True, response))

    threading.Thread(target=call, name="forgehand-provider", daemon=True).start()
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            success, result = results.get_nowait()
        except queue.Empty:
            if cancel_event.is_set():
                raise Cancelled("model request cancelled") from None
            if time.monotonic() >= deadline:
                raise WorkerTimeout("model request exceeded wall budget") from None
            time.sleep(0.02)
            continue
        if success:
            if not isinstance(result, ProviderResponse) or not isinstance(result.text, str):
                raise InternalError("provider returned an invalid object")
            for metric in (
                result.input_tokens,
                result.output_tokens,
                result.duration_ms,
            ):
                if metric is not None and (
                    isinstance(metric, bool) or not isinstance(metric, int) or metric < 0
                ):
                    raise InternalError("provider returned invalid metrics")
            return result
        if isinstance(result, ForgehandError):
            raise result
        if isinstance(result, Exception):
            raise InternalError("provider crashed") from result
        raise InternalError("provider failed")


def _attempt_model(
    request: RunRequest,
    provider: Provider,
    prompt: str,
    allowed: dict[str, Any],
    cancel_event: threading.Event,
    deadline: float,
) -> tuple[tuple[EditOperation, ...], int, int, int]:
    input_tokens = 0
    output_tokens = 0
    for attempt in range(1, request.limits.max_attempts + 1):
        if cancel_event.is_set():
            raise Cancelled("cancelled before model attempt")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WorkerTimeout("run exceeded wall budget")
        try:
            response = _provider_call(
                provider,
                prompt,
                request.limits.max_output_tokens,
                remaining,
                cancel_event,
            )
            input_tokens += response.input_tokens or 0
            output_tokens += response.output_tokens or 0
            try:
                operations = parse_proposal(response.text)
            except RequestError as exc:
                raise ProposalFailure("model proposal is invalid") from exc
            authorize_proposal(operations, allowed, request.workspace.root)
        except ForgehandError as exc:
            exc.attempts = attempt
            if (
                isinstance(exc, (ProviderFailure, ProposalFailure))
                and attempt < request.limits.max_attempts
            ):
                continue
            raise
        return operations, attempt, input_tokens, output_tokens
    raise InternalError("model attempt state is invalid")


def _negotiate(request: RunRequest) -> None:
    limits = request.limits
    if len(request.context.files) > CAPABILITY_LIMITS["max_context_files"]:
        raise CapabilityError("too many context files")
    if len(request.allowed_changes) > CAPABILITY_LIMITS["max_write_paths"]:
        raise CapabilityError("too many write paths")
    if len(request.validation) > CAPABILITY_LIMITS["max_validation_commands"]:
        raise CapabilityError("too many validations")
    if limits.wall_time_ms > CAPABILITY_LIMITS["max_wall_time_ms"]:
        raise CapabilityError("wall time exceeds capability")
    if limits.max_files_changed > CAPABILITY_LIMITS["max_files_changed"]:
        raise CapabilityError("file budget exceeds capability")
    if limits.max_bytes_written > CAPABILITY_LIMITS["max_bytes_written"]:
        raise CapabilityError("write budget exceeds capability")
    if limits.max_events > CAPABILITY_LIMITS["max_events"]:
        raise CapabilityError("event count exceeds capability")
    if limits.max_event_bytes > CAPABILITY_LIMITS["max_event_bytes"]:
        raise CapabilityError("event bytes exceed capability")
    if limits.max_files_changed < len(request.allowed_changes):
        raise CapabilityError("file budget is below authorized write paths")
    required_events = 2 + len(request.allowed_changes) + (3 * len(request.validation))
    if limits.max_events < required_events:
        raise CapabilityError("event budget cannot represent the run")
    terminal_size_bound = (
        2_048
        + sum(len(check.id.encode("utf-8")) + 256 for check in request.validation)
        + sum(len(change.path.encode("utf-8")) + 384 for change in request.allowed_changes)
    )
    if limits.max_event_bytes < terminal_size_bound:
        raise CapabilityError("event byte budget cannot represent the terminal result")
    for check in request.validation:
        if len(check.argv) > CAPABILITY_LIMITS["max_argv_items"]:
            raise CapabilityError("validation argv exceeds capability")
        if check.timeout_ms > CAPABILITY_LIMITS["max_validation_timeout_ms"]:
            raise CapabilityError("validation timeout exceeds capability")
        if check.argv[0] not in ALLOWED_VALIDATION_EXECUTABLES:
            raise CapabilityError("validation executable is not advertised")
        if not network_isolation_supported() or not filesystem_isolation_supported():
            raise CapabilityError("validation kernel isolation is unavailable")
        if not validation_argv_allowed(check.argv):
            raise CapabilityError("validation argv is outside the narrow local policy")


def _context_sensitive_counts(
    context: tuple[ContextDocument, ...],
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for document in context:
        for category, count in sensitive_counts(document.content).items():
            counts[category] = counts.get(category, 0) + count
    return counts


def _terminal_validations(
    request: RunRequest,
    results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    completed = {result["validation_id"] for result in results}
    return [
        *results,
        *[
            {
                "validation_id": check.id,
                "status": "not_run",
                "exit_code": None,
                "duration_ms": 0,
                "stdout_sha256": None,
                "stderr_sha256": None,
                "output_truncated": False,
            }
            for check in request.validation
            if check.id not in completed
        ],
    ]


def _validation_record(result: ValidationResult) -> dict[str, Any]:
    status = (
        "cancelled"
        if result.cancelled
        else "timed_out"
        if result.timed_out
        else "passed"
        if result.exit_code == 0
        else "failed"
    )
    return {
        "validation_id": result.id,
        "status": status,
        "exit_code": None if result.cancelled or result.timed_out else result.exit_code,
        "duration_ms": result.duration_ms,
        "stdout_sha256": result.stdout_sha256,
        "stderr_sha256": result.stderr_sha256,
        "output_truncated": result.output_truncated,
    }


def _final_changes(request: RunRequest, visible: set[str]) -> dict[str, list[dict[str, Any]]]:
    created: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    by_path = {change.path: change for change in request.allowed_changes}
    for path in sorted(visible):
        change = by_path[path]
        data = (request.workspace.root / path).read_bytes()
        digest = sha256_bytes(data)
        if change.operation == "create":
            created.append({"path": path, "sha256": digest, "bytes": len(data)})
        else:
            modified.append(
                {
                    "path": path,
                    "before_sha256": change.before_sha256,
                    "after_sha256": digest,
                    "bytes": len(data),
                }
            )
    return {"created": created, "modified": modified}


def _emit_terminal(
    emitter: EventEmitter,
    request: RunRequest,
    *,
    status: str,
    exit_code: int,
    summary: str,
    error: ForgehandError | None,
    changes: dict[str, list[dict[str, Any]]],
    validations: list[dict[str, Any]],
    rollback_performed: bool,
    rollback_succeeded: bool,
    started: float,
    bytes_written: int,
    redaction_count: int,
    redaction_categories: set[str],
    attempts: int,
    input_tokens: int,
    output_tokens: int,
) -> None:
    fields: dict[str, Any] = {
        "status": status,
        "exit_code": exit_code,
        "summary": summary,
        "changes": changes,
        "validations": validations,
        "rollback": {
            "performed": rollback_performed,
            "status": (
                "succeeded"
                if rollback_performed and rollback_succeeded
                else "failed"
                if rollback_performed
                else "not_needed"
            ),
        },
        "usage": {
            "wall_time_ms": min(3_600_000, int((time.monotonic() - started) * 1_000)),
            "event_count": emitter.count + 1,
            "files_changed": len(changes["created"]) + len(changes["modified"]),
            "bytes_written": bytes_written,
            "model_attempts": attempts,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        },
        "redactions": {
            "count": redaction_count,
            "categories": sorted(redaction_categories),
        },
    }
    if error is not None:
        fields["error"] = {
            "code": error.code,
            "message": error.summary,
            "retryable": error.retryable,
        }
    emitter.emit("run.finished", **fields)


def execute(
    raw_request: Any,
    provider: Provider,
    emit: Emit,
    cancel_event: threading.Event | None = None,
) -> RunOutcome:
    """Execute one canonical request and emit metadata-only protocol events."""

    cancel = cancel_event or threading.Event()
    started = time.monotonic()
    try:
        request = parse_request(raw_request)
    except RequestError:
        protocol_error_event(emit)
        return RunOutcome(20, "protocol_error", "invalid_request", False)

    emitter = EventEmitter(
        emit,
        run_id=request.run_id,
        max_events=request.limits.max_events,
        max_event_bytes=request.limits.max_event_bytes,
    )
    writes_started = False
    workspace_ready = False
    bytes_written = 0
    attempts = 0
    input_tokens = 0
    output_tokens = 0
    redactions = 0
    redaction_categories: set[str] = set()
    validation_results: list[dict[str, Any]] = []
    changes: dict[str, list[dict[str, Any]]] = {"created": [], "modified": []}
    rollback_files = RollbackCheckpoint((), None)
    try:
        _negotiate(request)
        emitter.emit(
            "run.started",
            reserve_terminal=True,
            request_id=request.request_id,
        )
        root = assert_workspace_ready(request)
        workspace_ready = True
        if cancel.is_set():
            raise Cancelled("cancelled during preflight")
        context = load_context(request, root)
        allowed = validate_allowed_changes(request, root)
        rollback_files = capture_rollback_files(root, request.allowed_changes)
        context_sensitive = _context_sensitive_counts(context)
        if context_sensitive:
            redactions = sum(context_sensitive.values())
            redaction_categories.update(context_sensitive)
            raise PolicyError("explicit context contains a forbidden secret form")
        deadline = started + request.limits.wall_timeout_seconds
        operations, attempts, input_tokens, output_tokens = _attempt_model(
            request,
            provider,
            _prompt(request, context),
            allowed,
            cancel,
            deadline,
        )
        if cancel.is_set():
            raise Cancelled("cancelled after model attempt")
        if time.monotonic() >= deadline:
            raise WorkerTimeout("run exceeded wall budget")
        authorize_proposal(operations, allowed, root)
        bytes_written = sum(len(operation.content.encode("utf-8")) for operation in operations)
        if bytes_written > request.limits.max_bytes_written:
            raise BudgetError("model proposal exceeds write budget")
        if len(operations) > request.limits.max_files_changed:
            raise BudgetError("model proposal exceeds file budget")
        writes_started = True
        applied = apply_operations(root, operations)
        applied_modes = {
            operation.path: stat.S_IMODE((root / operation.path).stat().st_mode)
            for operation in operations
        }
        verify_scope(root, {change.path for change in request.allowed_changes})
        for operation, metadata in zip(operations, applied, strict=True):
            fields: dict[str, Any] = {
                "operation": "create" if operation.operation == "create" else "modify",
                "path": operation.path,
                "after_sha256": metadata["sha256"],
            }
            if operation.before_sha256 is not None:
                fields["before_sha256"] = operation.before_sha256
            emitter.emit("file.changed", reserve_terminal=True, **fields)
        for check in request.validation:
            if cancel.is_set():
                raise Cancelled("cancelled before validation")
            emitter.emit(
                "validation.started",
                reserve_terminal=True,
                validation_id=check.id,
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WorkerTimeout("run exceeded wall budget")
            result = run_check(root, check, cancel, remaining)
            verify_revision(root, request.workspace.base_revision)
            verify_scope(root, {change.path for change in request.allowed_changes})
            if any(
                stat.S_IMODE((root / path).stat().st_mode) != mode
                for path, mode in applied_modes.items()
            ):
                raise SafetyViolation("validation changed a file mode")
            record = _validation_record(result)
            validation_results.append(record)
            if result.redaction_count:
                redactions += result.redaction_count
                redaction_categories.update(result.redaction_categories)
                emitter.emit(
                    "diagnostic",
                    reserve_terminal=True,
                    severity="warning",
                    code="OUTPUT_REDACTED",
                    message="Sensitive metadata was replaced with [REDACTED].",
                )
            emitter.emit(
                "validation.finished",
                reserve_terminal=True,
                validation_id=result.id,
                status=record["status"],
                exit_code=record["exit_code"],
                duration_ms=result.duration_ms,
            )
            if result.cancelled:
                raise Cancelled("validation cancelled")
            if result.timed_out or result.exit_code != 0:
                raise ValidationFailure("validation failed")
        visible = verify_scope(root, {change.path for change in request.allowed_changes})
        verify_revision(root, request.workspace.base_revision)
        changes = _final_changes(request, visible)
        if time.monotonic() >= deadline:
            raise WorkerTimeout("run exceeded wall budget")
        _emit_terminal(
            emitter,
            request,
            status="succeeded",
            exit_code=0,
            summary="The authorized candidate changes passed validation.",
            error=None,
            changes=changes,
            validations=_terminal_validations(request, validation_results),
            rollback_performed=False,
            rollback_succeeded=True,
            started=started,
            bytes_written=bytes_written,
            redaction_count=redactions,
            redaction_categories=redaction_categories,
            attempts=attempts,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )
        rollback_files.discard()
        return RunOutcome(0, "succeeded", None, False)
    except ForgehandError as exc:
        attempts = max(attempts, exc.attempts)
        rollback_performed = workspace_ready and (writes_started or isinstance(exc, Cancelled))
        rollback_succeeded = (
            rollback(
                request.workspace.root,
                request.workspace.base_revision,
                rollback_files,
            )
            if rollback_performed
            else True
        )
        if not rollback_performed:
            try:
                rollback_files.discard()
            except OSError:
                rollback_succeeded = False
        if not rollback_succeeded:
            exc = InternalError("rollback failed")
        status = exc.status
        exit_code = exc.exit_code
        _emit_terminal(
            emitter,
            request,
            status=status,
            exit_code=exit_code,
            summary=exc.summary,
            error=exc,
            changes={"created": [], "modified": []},
            validations=_terminal_validations(request, validation_results),
            rollback_performed=rollback_performed,
            rollback_succeeded=rollback_succeeded,
            started=started,
            bytes_written=bytes_written,
            redaction_count=redactions,
            redaction_categories=redaction_categories,
            attempts=attempts,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )
        return RunOutcome(exit_code, status, exc.kind, rollback_performed and rollback_succeeded)
    except Exception:  # noqa: BLE001 - emit a redacted terminal event at the boundary
        rollback_performed = workspace_ready and writes_started
        rollback_succeeded = (
            rollback(
                request.workspace.root,
                request.workspace.base_revision,
                rollback_files,
            )
            if rollback_performed
            else True
        )
        if not rollback_performed:
            try:
                rollback_files.discard()
            except OSError:
                rollback_succeeded = False
        exc = InternalError("unhandled worker failure")
        _emit_terminal(
            emitter,
            request,
            status="internal_error",
            exit_code=30,
            summary=exc.summary,
            error=exc,
            changes={"created": [], "modified": []},
            validations=_terminal_validations(request, validation_results),
            rollback_performed=rollback_performed,
            rollback_succeeded=rollback_succeeded,
            started=started,
            bytes_written=bytes_written,
            redaction_count=redactions,
            redaction_categories=redaction_categories,
            attempts=attempts,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )
        return RunOutcome(30, "internal_error", "internal_error", rollback_succeeded)
