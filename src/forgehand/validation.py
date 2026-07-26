"""Bounded, shell-free validation with POSIX process-group cancellation."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .errors import Cancelled, InternalError
from .privacy import SensitiveByteScanner
from .schema import ValidationCheck
from .workspace import contained_path

CAPTURE_LIMIT = 65_536
_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ERRNO = 0x00050000
_BPF_LD_W_ABS = 0x20
_BPF_JMP_JEQ_K = 0x15
_BPF_RET_K = 0x06
_AUDIT_ARCH = {
    "x86_64": 0xC000003E,
    "aarch64": 0xC00000B7,
}
_DENIED_SYSCALLS = {
    "x86_64": (
        90,
        91,
        92,
        93,
        94,
        132,
        188,
        189,
        190,
        197,
        198,
        199,
        235,
        260,
        261,
        268,
        280,
        41,
        42,
        43,
        44,
        45,
        46,
        47,
        48,
        49,
        50,
        51,
        52,
        53,
        54,
        55,
        288,
        299,
        307,
        425,
        426,
        427,
        452,
    ),
    "aarch64": (
        5,
        6,
        7,
        14,
        15,
        16,
        52,
        53,
        54,
        55,
        88,
        198,
        199,
        200,
        201,
        202,
        203,
        204,
        205,
        206,
        207,
        208,
        209,
        210,
        211,
        212,
        242,
        243,
        269,
        425,
        426,
        427,
        452,
    ),
}
_LANDLOCK_CREATE_RULESET = 444
_LANDLOCK_ADD_RULE = 445
_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_MINIMUM_LANDLOCK_ABI = 3
_LANDLOCK_RULE_PATH_BENEATH = 1
_LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
_LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
_LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
_LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
_LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
_LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
_LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
_LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
_LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
_LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
_LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
_LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
_LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
_LANDLOCK_ACCESS_FS_REFER = 1 << 13
_LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14
_LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def _landlock_rights(abi: int) -> tuple[int, int]:
    handled = (
        _LANDLOCK_ACCESS_FS_EXECUTE
        | _LANDLOCK_ACCESS_FS_WRITE_FILE
        | _LANDLOCK_ACCESS_FS_READ_FILE
        | _LANDLOCK_ACCESS_FS_READ_DIR
        | _LANDLOCK_ACCESS_FS_REMOVE_DIR
        | _LANDLOCK_ACCESS_FS_REMOVE_FILE
        | _LANDLOCK_ACCESS_FS_MAKE_CHAR
        | _LANDLOCK_ACCESS_FS_MAKE_DIR
        | _LANDLOCK_ACCESS_FS_MAKE_REG
        | _LANDLOCK_ACCESS_FS_MAKE_SOCK
        | _LANDLOCK_ACCESS_FS_MAKE_FIFO
        | _LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | _LANDLOCK_ACCESS_FS_MAKE_SYM
    )
    read_only = (
        _LANDLOCK_ACCESS_FS_EXECUTE | _LANDLOCK_ACCESS_FS_READ_FILE | _LANDLOCK_ACCESS_FS_READ_DIR
    )
    if abi >= 2:
        handled |= _LANDLOCK_ACCESS_FS_REFER
    if abi >= 3:
        handled |= _LANDLOCK_ACCESS_FS_TRUNCATE
    if abi >= 5:
        handled |= _LANDLOCK_ACCESS_FS_IOCTL_DEV
    return handled, read_only


def _landlock_abi() -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    abi = libc.syscall(
        _LANDLOCK_CREATE_RULESET,
        ctypes.c_void_p(),
        0,
        _LANDLOCK_CREATE_RULESET_VERSION,
    )
    if abi < 1:
        raise OSError(ctypes.get_errno(), "Landlock ABI is unavailable")
    return abi


def _install_filesystem_landlock(
    temporary_root: Path,
    worktree: Path,
) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    abi = _landlock_abi()
    if abi < _MINIMUM_LANDLOCK_ABI:
        raise OSError(errno.ENOTSUP, "Landlock ABI 3 or newer is required")
    handled, read_only = _landlock_rights(abi)
    ruleset_attr = _LandlockRulesetAttr(handled)
    ruleset_fd = libc.syscall(
        _LANDLOCK_CREATE_RULESET,
        ctypes.byref(ruleset_attr),
        ctypes.sizeof(ruleset_attr),
        0,
    )
    if ruleset_fd < 0:
        raise OSError(ctypes.get_errno(), "Landlock ruleset creation failed")
    opened: list[int] = []
    try:
        entries = [
            (temporary_root, handled),
            (worktree, read_only),
            *[
                (path, read_only)
                for path in (
                    Path("/usr"),
                    Path("/lib"),
                    Path("/lib64"),
                    Path("/bin"),
                )
                if path.exists()
            ],
        ]
        loader_cache = Path("/etc/ld.so.cache")
        if loader_cache.is_file():
            entries.append((loader_cache, _LANDLOCK_ACCESS_FS_READ_FILE))
        for path, access in entries:
            descriptor = os.open(path, os.O_PATH | os.O_CLOEXEC)
            opened.append(descriptor)
            rule = _LandlockPathBeneathAttr(access, descriptor)
            if (
                libc.syscall(
                    _LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    _LANDLOCK_RULE_PATH_BENEATH,
                    ctypes.byref(rule),
                    0,
                )
                != 0
            ):
                raise OSError(ctypes.get_errno(), "Landlock path rule failed")
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
        if libc.syscall(_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0) != 0:
            raise OSError(ctypes.get_errno(), "Landlock restriction failed")
    finally:
        for descriptor in opened:
            os.close(descriptor)
        os.close(ruleset_fd)


def _install_network_seccomp() -> None:
    machine = platform.machine().lower()
    if machine not in _AUDIT_ARCH:
        raise OSError("unsupported architecture for validation network isolation")
    instructions = [
        _SockFilter(_BPF_LD_W_ABS, 0, 0, 4),
        _SockFilter(_BPF_JMP_JEQ_K, 1, 0, _AUDIT_ARCH[machine]),
        _SockFilter(_BPF_RET_K, 0, 0, _SECCOMP_RET_KILL_PROCESS),
        _SockFilter(_BPF_LD_W_ABS, 0, 0, 0),
    ]
    for syscall_number in _DENIED_SYSCALLS[machine]:
        instructions.extend(
            [
                _SockFilter(_BPF_JMP_JEQ_K, 0, 1, syscall_number),
                _SockFilter(_BPF_RET_K, 0, 0, _SECCOMP_RET_ERRNO | 1),
            ]
        )
    instructions.append(_SockFilter(_BPF_RET_K, 0, 0, _SECCOMP_RET_ALLOW))
    program_array = (_SockFilter * len(instructions))(*instructions)
    program = _SockFprog(len(instructions), program_array)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
    if libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(program)) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_SECCOMP failed")


def _install_validation_sandbox(
    temporary_root: Path,
    worktree: Path,
) -> None:
    _install_filesystem_landlock(temporary_root, worktree)
    _install_network_seccomp()


@lru_cache(maxsize=1)
def network_isolation_supported() -> bool:
    if os.name != "posix" or platform.system() != "Linux":
        return False
    try:
        completed = subprocess.run(
            ["/bin/true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=_install_network_seccomp,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


@lru_cache(maxsize=1)
def filesystem_isolation_supported() -> bool:
    if os.name != "posix" or platform.system() != "Linux":
        return False
    try:
        if _landlock_abi() < _MINIMUM_LANDLOCK_ABI:
            return False
        interpreter = shutil.which(
            "python3",
            path="/usr/local/bin:/usr/bin:/bin",
        )
        if interpreter is None:
            return False
        with tempfile.TemporaryDirectory(prefix="forgehand-landlock-") as raw_root:
            root = Path(raw_root)
            allowed = root / "allowed"
            denied = root / "denied"
            allowed.mkdir()
            denied.mkdir()
            (denied / "secret").write_text("sentinel", encoding="utf-8")
            script = (
                "from pathlib import Path;"
                f"secret=Path({str(denied / 'secret')!r});"
                "read_denied=False;"
                "\ntry: secret.read_text()\n"
                "except PermissionError: read_denied=True\n"
                "if not read_denied: raise SystemExit(40)\n"
                f"Path({str(allowed / 'inside')!r}).write_text('ok');"
                "write_denied=False;"
                f"\ntry: Path({str(denied / 'outside')!r}).write_text('blocked')\n"
                "except PermissionError: write_denied=True\n"
                "if not write_denied: raise SystemExit(41)\n"
            )
            completed = subprocess.run(
                [interpreter, "-c", script],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=lambda: _install_filesystem_landlock(allowed, allowed),
                timeout=2,
                check=False,
            )
            return (
                completed.returncode == 0
                and (allowed / "inside").read_text(encoding="utf-8") == "ok"
                and not (denied / "outside").exists()
            )
    except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
        return False


def validation_argv_allowed(argv: tuple[str, ...]) -> bool:
    if len(argv) < 3 or argv[:3] != ("python3", "-m", "unittest"):
        return False
    return all(argument not in {"-c", "-", "--locals"} for argument in argv[3:])


@dataclass(frozen=True)
class ValidationResult:
    id: str
    exit_code: int
    duration_ms: int
    stdout_sha256: str
    stderr_sha256: str
    output_truncated: bool
    timed_out: bool
    cancelled: bool
    redaction_count: int
    redaction_categories: tuple[str, ...]


def _stop_process_group(process: subprocess.Popen[bytes]) -> None:
    def group_exists() -> bool:
        try:
            os.killpg(process.pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    stages = ((signal.SIGINT, 5.0), (signal.SIGTERM, 5.0), (signal.SIGKILL, 1.0))
    for sig, wait_seconds in stages:
        if not group_exists():
            return
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            process.poll()
            if not group_exists():
                return
            time.sleep(0.02)
    try:
        process.wait(timeout=0.1)
    except subprocess.TimeoutExpired:
        pass


@dataclass
class _DigestDrain:
    stream: object
    digest: object
    retained_bytes: int = 0
    total_bytes: int = 0
    retained: bytearray = field(default_factory=bytearray)
    sensitive: SensitiveByteScanner = field(default_factory=SensitiveByteScanner)

    def run(self) -> None:
        try:
            while True:
                chunk = self.stream.read(8_192)  # type: ignore[union-attr]
                if not chunk:
                    break
                self.total_bytes += len(chunk)
                self.sensitive.feed(chunk)
                remaining = CAPTURE_LIMIT - self.retained_bytes
                if remaining > 0:
                    retained = chunk[:remaining]
                    self.digest.update(retained)  # type: ignore[union-attr]
                    self.retained.extend(retained)
                    self.retained_bytes += len(retained)
        except (OSError, ValueError):
            return


def run_check(
    root: Path,
    check: ValidationCheck,
    cancel_event: threading.Event,
    remaining_seconds: float,
) -> ValidationResult:
    cwd = contained_path(root, check.cwd)
    if not cwd.is_dir():
        raise InternalError("validation cwd is not a directory")
    timeout = min(check.timeout_seconds, remaining_seconds)
    if timeout <= 0:
        raise Cancelled("wall timeout")
    temporary_home = tempfile.TemporaryDirectory(prefix="forgehand-validation-")
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": temporary_home.name,
        "TMPDIR": temporary_home.name,
        "HTTP_PROXY": "",
        "HTTPS_PROXY": "",
        "ALL_PROXY": "",
        "NO_PROXY": "",
    }
    try:
        process = subprocess.Popen(
            list(check.argv),
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=lambda: _install_validation_sandbox(
                Path(temporary_home.name),
                root,
            ),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        temporary_home.cleanup()
        raise InternalError("validation process could not start") from exc

    assert process.stdout is not None
    assert process.stderr is not None
    stdout = _DigestDrain(process.stdout, hashlib.sha256())
    stderr = _DigestDrain(process.stderr, hashlib.sha256())
    threads = [
        threading.Thread(target=stdout.run, name="forgehand-stdout", daemon=True),
        threading.Thread(target=stderr.run, name="forgehand-stderr", daemon=True),
    ]
    for thread in threads:
        thread.start()
    started = time.monotonic()
    timed_out = False
    cancelled = False
    try:
        while process.poll() is None:
            if cancel_event.is_set():
                cancelled = True
                _stop_process_group(process)
                break
            if time.monotonic() - started >= timeout:
                timed_out = True
                _stop_process_group(process)
                break
            time.sleep(0.02)
        process.wait()
        for thread in threads:
            thread.join(timeout=2)
    finally:
        if process.poll() is None or any(thread.is_alive() for thread in threads):
            _stop_process_group(process)
            process.stdout.close()
            process.stderr.close()
            for thread in threads:
                thread.join(timeout=1)
        temporary_home.cleanup()
    exit_code = process.returncode if process.returncode is not None else 255
    return ValidationResult(
        check.id,
        exit_code,
        int((time.monotonic() - started) * 1_000),
        stdout.digest.hexdigest(),  # type: ignore[union-attr]
        stderr.digest.hexdigest(),  # type: ignore[union-attr]
        stdout.total_bytes > CAPTURE_LIMIT or stderr.total_bytes > CAPTURE_LIMIT,
        timed_out,
        cancelled,
        sum(stdout.sensitive.counts.values()) + sum(stderr.sensitive.counts.values()),
        tuple(sorted(stdout.sensitive.counts.keys() | stderr.sensitive.counts.keys())),
    )
