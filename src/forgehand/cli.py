"""Forgehand console interface."""

from __future__ import annotations

import argparse
import json
import shutil
import signal
import sys
import threading
from collections.abc import Sequence
from typing import Any

from . import __version__
from .engine import execute, protocol_error_event
from .errors import CapabilityError, ForgehandError, RequestError
from .provider import Provider, ProviderResponse, load_config, make_provider
from .schema import (
    ALLOWED_VALIDATION_EXECUTABLES,
    CAPABILITY_LIMITS,
    FIXED_PRIVACY,
    MAX_REQUEST_BYTES,
    PROTOCOL,
    strict_json_loads,
)
from .validation import filesystem_isolation_supported, network_isolation_supported


def capabilities() -> dict[str, Any]:
    if not network_isolation_supported() or not filesystem_isolation_supported():
        raise CapabilityError("required validation isolation is unavailable")
    return {
        "protocol": PROTOCOL,
        "worker": {"name": "forgehand", "version": __version__},
        "features": {
            "repository": {
                "kind": "git",
                "isolated_worktree": True,
                "object_formats": ["sha1", "sha256"],
            },
            "context": {
                "explicit_files_only": True,
                "directory_scans": False,
                "symlink_traversal": False,
            },
            "writes": {
                "create": True,
                "modify": True,
                "delete": False,
                "rename": False,
                "atomic": True,
                "rollback": True,
            },
            "validation": {
                "direct_exec": True,
                "request_environment": False,
                "allowed_executables": list(ALLOWED_VALIDATION_EXECUTABLES),
            },
            "cancellation": {
                "signals": ["SIGINT", "SIGTERM"],
                "grace_period_ms": 12_000,
            },
            "event_types": [
                "run.started",
                "file.changed",
                "validation.started",
                "validation.finished",
                "diagnostic",
                "protocol.error",
                "run.finished",
            ],
        },
        "limits": dict(CAPABILITY_LIMITS),
        "privacy": dict(FIXED_PRIVACY),
        "extensions": ["forgehand.local-model-provider/v1"],
    }


def _emit(event: dict[str, Any]) -> None:
    sys.stdout.write(
        json.dumps(event, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
    )
    sys.stdout.flush()


class _FailingProvider:
    def __init__(self, failure: ForgehandError) -> None:
        self.failure = failure

    def complete(
        self,
        prompt: str,
        *,
        max_tokens: int,
        timeout_seconds: float,
    ) -> ProviderResponse:
        del prompt, max_tokens, timeout_seconds
        raise self.failure


def _run(protocol: str) -> int:
    if protocol != PROTOCOL:
        protocol_error_event(_emit, "UNSUPPORTED_PROTOCOL")
        return 20
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        protocol_error_event(_emit, "REQUEST_TOO_LARGE")
        return 20
    try:
        request = strict_json_loads(raw.decode("utf-8"))
    except (UnicodeError, RequestError):
        protocol_error_event(_emit)
        return 20
    try:
        provider: Provider = make_provider(load_config())
    except ForgehandError as exc:
        provider = _FailingProvider(exc)

    cancel = threading.Event()
    old_int = signal.getsignal(signal.SIGINT)
    old_term = signal.getsignal(signal.SIGTERM)

    def signal_handler(_: int, __: object) -> None:
        cancel.set()

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    try:
        return execute(request, provider, _emit, cancel).exit_code
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)


def _doctor() -> int:
    git_path = shutil.which("git")
    checks: list[tuple[str, bool, str]] = [
        (
            "python",
            sys.version_info >= (3, 11),
            f"{sys.version_info.major}.{sys.version_info.minor}",
        ),
        ("git", git_path is not None, "available" if git_path else "missing"),
        (
            "validation network isolation",
            network_isolation_supported(),
            "Linux seccomp network deny" if network_isolation_supported() else "unavailable",
        ),
        (
            "validation filesystem isolation",
            filesystem_isolation_supported(),
            "Linux Landlock ABI 3+ read/write confinement"
            if filesystem_isolation_supported()
            else "unavailable",
        ),
    ]
    try:
        load_config()
        checks.append(("configuration", True, "valid loopback-only provider"))
    except ForgehandError:
        checks.append(("configuration", False, "invalid"))
    print(f"Forgehand {__version__} diagnostics")
    for name, okay, detail in checks:
        print(f"[{'ok' if okay else 'fail'}] {name}: {detail}")
    print("No project, source, task, prompt, or environment content was emitted.")
    return 0 if all(item[1] for item in checks) else 30


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="forgehand")
    parser.add_argument(
        "--version",
        action="version",
        version=f"forgehand {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    capabilities_parser = subparsers.add_parser("capabilities")
    capabilities_parser.add_argument("--protocol", required=True)
    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--protocol", required=True)
    subparsers.add_parser("doctor")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "capabilities":
        if args.protocol != PROTOCOL:
            return 20
        try:
            document = capabilities()
        except CapabilityError:
            return 20
        print(
            json.dumps(
                document,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            )
        )
        return 0
    if args.command == "run":
        return _run(args.protocol)
    if args.command == "doctor":
        return _doctor()
    return 30
