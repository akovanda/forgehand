"""Internal error taxonomy.

Exception messages are intentionally never sent to protocol output.  They are
useful to embedders and tests, while the CLI emits only the stable ``kind``.
"""

from __future__ import annotations


class ForgehandError(Exception):
    """Base for failures with a stable, non-content-bearing classification."""

    kind = "worker_error"
    exit_code = 30

    status = "internal_error"
    code = "INTERNAL_ERROR"
    summary = "The worker could not complete the run safely."
    retryable = False

    def __init__(self, message: str = "") -> None:
        super().__init__(message)
        self.attempts = 0


class Rejection(ForgehandError):
    kind = "protocol_error"
    exit_code = 20
    status = "protocol_error"
    code = "PROTOCOL_ERROR"
    summary = "The request is not valid for local-worker/v1."


class RequestError(Rejection):
    kind = "invalid_request"
    code = "INVALID_REQUEST"


class CapabilityError(Rejection):
    kind = "capability_mismatch"
    code = "CAPABILITY_MISMATCH"
    summary = "The request exceeds the worker's advertised capabilities."


class PolicyError(ForgehandError):
    kind = "policy_rejected"
    exit_code = 10
    status = "refused"
    code = "POLICY_REFUSED"
    summary = "The worker refused the request under its local safety policy."


class WorkspaceError(ForgehandError):
    kind = "precondition_failed"
    exit_code = 10
    status = "precondition_failed"
    code = "PRECONDITION_FAILED"
    summary = "A repository, context, or write precondition did not match."


class TaskFailure(ForgehandError):
    kind = "task_failed"
    exit_code = 10
    status = "refused"
    code = "TASK_REFUSED"
    summary = "The local model did not produce an acceptable bounded change."


class ProviderFailure(TaskFailure):
    kind = "provider_failure"
    code = "PROVIDER_FAILURE"
    retryable = True


class ProposalFailure(TaskFailure):
    kind = "proposal_rejected"
    code = "PROPOSAL_REJECTED"


class ValidationFailure(TaskFailure):
    kind = "validation_failed"
    status = "validation_failed"
    code = "VALIDATION_FAILED"
    summary = "An authorized validation failed and candidate changes were rolled back."


class InternalError(ForgehandError):
    kind = "internal_error"
    exit_code = 30


class SafetyViolation(InternalError):
    code = "UNSAFE_WORKTREE_STATE"
    summary = "The worker detected a forbidden repository mutation."


class WorkerTimeout(InternalError):
    kind = "budget_exhausted"
    exit_code = 10
    status = "budget_exhausted"
    code = "WALL_TIME_EXCEEDED"
    summary = "The run exhausted its wall-time budget and was rolled back."


class BudgetError(WorkerTimeout):
    code = "BUDGET_EXHAUSTED"


class Cancelled(ForgehandError):
    kind = "cancelled"
    exit_code = 130
    status = "cancelled"
    code = "CANCELLED"
    summary = "Cancellation completed and candidate changes were rolled back."
