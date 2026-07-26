"""Git and filesystem containment for candidate edits."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .errors import InternalError, PolicyError, SafetyViolation, WorkspaceError
from .schema import AllowedChange, ContextFile, EditOperation, RunRequest

GIT_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
}


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _git(
    root: Path,
    *args: str,
    check: bool = True,
    index_file: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    environment = GIT_ENV
    if index_file is not None:
        environment = {**GIT_ENV, "GIT_INDEX_FILE": str(index_file)}
    try:
        result = subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "-c",
                "credential.helper=",
                "-c",
                "protocol.file.allow=never",
                *args,
            ],
            cwd=root,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkspaceError("Git invocation failed") from exc
    if check and result.returncode != 0:
        raise WorkspaceError("Git command failed")
    return result


@contextmanager
def _isolated_index(root: Path) -> Iterator[Path]:
    raw_path = _git(root, "rev-parse", "--git-path", "index").stdout
    if raw_path.endswith(b"\n"):
        raw_path = raw_path[:-1]
    index_path = Path(os.fsdecode(raw_path))
    if not index_path.is_absolute():
        index_path = root / index_path
    try:
        info = index_path.lstat()
    except OSError as exc:
        raise WorkspaceError("Git index is unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise WorkspaceError("Git index is not a regular file")

    temporary = tempfile.TemporaryDirectory(prefix="forgehand-index-")
    copied_index = Path(temporary.name) / "index"
    try:
        shutil.copyfile(index_path, copied_index)
        for candidate in index_path.parent.iterdir():
            candidate_info = candidate.lstat()
            if candidate.name.startswith("sharedindex.") and stat.S_ISREG(candidate_info.st_mode):
                shutil.copyfile(candidate, Path(temporary.name) / candidate.name)
        yield copied_index
    except OSError as exc:
        raise WorkspaceError("isolated Git index failed") from exc
    finally:
        temporary.cleanup()


def _path_components_no_symlink(root: Path, relative: str, *, leaf_may_not_exist: bool) -> Path:
    current = root
    parts = relative.split("/")
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if index != len(parts) - 1 or not leaf_may_not_exist:
                raise WorkspaceError("path component does not exist") from None
            return current
        if stat.S_ISLNK(info.st_mode):
            raise WorkspaceError("symlink paths are forbidden")
        if index != len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise WorkspaceError("path parent is not a directory")
        if index != len(parts) - 1 and (current / ".git").exists():
            raise WorkspaceError("nested Git repositories are outside write authority")
    return current


def contained_path(root: Path, relative: str, *, leaf_may_not_exist: bool = False) -> Path:
    if relative == ".":
        return root
    path = _path_components_no_symlink(root, relative, leaf_may_not_exist=leaf_may_not_exist)
    try:
        resolved_parent = path.parent.resolve(strict=True)
    except OSError as exc:
        raise WorkspaceError("path parent cannot be resolved") from exc
    if resolved_parent != root and root not in resolved_parent.parents:
        raise WorkspaceError("path escapes workspace")
    return path


def _changed_paths(root: Path) -> set[str]:
    with _isolated_index(root) as index_file:
        tracked = _git(
            root,
            "diff",
            "--name-only",
            "-z",
            "HEAD",
            "--",
            index_file=index_file,
        ).stdout
        untracked = _git(
            root,
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            index_file=index_file,
        ).stdout
        staged = _git(
            root,
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "HEAD",
            "--",
            index_file=index_file,
        ).stdout
    paths: set[str] = set()
    for output in (tracked, untracked, staged):
        for raw in output.split(b"\0"):
            if raw:
                paths.add(raw.decode("utf-8", "surrogateescape"))
    return paths


def _is_tracked(root: Path, relative: str) -> bool:
    return _git(root, "ls-files", "--error-unmatch", "--", relative, check=False).returncode == 0


def _is_ignored(root: Path, relative: str) -> bool:
    result = _git(root, "check-ignore", "-q", "--", relative, check=False)
    if result.returncode not in {0, 1}:
        raise WorkspaceError("Git ignore check failed")
    return result.returncode == 0


def assert_workspace_ready(request: RunRequest) -> Path:
    root = request.workspace.root
    try:
        info = root.lstat()
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise WorkspaceError("workspace is unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or resolved != root:
        raise WorkspaceError("workspace root must be a canonical directory")
    git_root = _git(root, "rev-parse", "--show-toplevel").stdout.rstrip(b"\n")
    try:
        decoded_root = Path(git_root.decode("utf-8"))
    except UnicodeError as exc:
        raise WorkspaceError("Git root is not UTF-8") from exc
    if decoded_root != root:
        raise WorkspaceError("workspace root is not the Git root")
    actual_revision = _git(root, "rev-parse", "HEAD").stdout.decode("ascii").strip()
    if actual_revision != request.workspace.base_revision:
        raise WorkspaceError("base revision mismatch")
    if _changed_paths(root):
        raise WorkspaceError("workspace is not clean")
    return root


@dataclass(frozen=True)
class ContextDocument:
    spec: ContextFile
    content: str


@dataclass(frozen=True)
class RollbackFile:
    path: str
    operation: str
    backup: Path | None


@dataclass
class RollbackCheckpoint:
    files: tuple[RollbackFile, ...]
    temporary: tempfile.TemporaryDirectory[str] | None

    def discard(self) -> None:
        if self.temporary is not None:
            self.temporary.cleanup()
            self.temporary = None


@dataclass(frozen=True)
class FileMetadata:
    uid: int
    gid: int
    mode: int
    xattrs: tuple[tuple[str, bytes], ...]


def _file_metadata(path: Path) -> FileMetadata:
    try:
        info = path.stat()
        xattrs = tuple(
            (name, os.getxattr(path, name, follow_symlinks=False))
            for name in sorted(os.listxattr(path, follow_symlinks=False))
        )
    except OSError as exc:
        raise WorkspaceError("file metadata cannot be read") from exc
    return FileMetadata(
        uid=info.st_uid,
        gid=info.st_gid,
        mode=stat.S_IMODE(info.st_mode),
        xattrs=xattrs,
    )


def load_context(request: RunRequest, root: Path) -> tuple[ContextDocument, ...]:
    documents: list[ContextDocument] = []
    total = 0
    for spec in request.context.files:
        path = contained_path(root, spec.path)
        if not _is_tracked(root, spec.path):
            raise WorkspaceError("context must be tracked at the base revision")
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                raise WorkspaceError("context is not a regular file")
            if total + info.st_size > request.context.max_bytes:
                raise PolicyError("context byte cap exceeded")
            data = path.read_bytes()
        except OSError as exc:
            raise WorkspaceError("context cannot be read") from exc
        total += len(data)
        if total > request.context.max_bytes:
            raise PolicyError("context byte cap exceeded")
        if b"\x00" in data:
            raise PolicyError("binary context is forbidden")
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PolicyError("non-UTF-8 context is forbidden") from exc
        if sha256_bytes(data) != spec.sha256:
            raise WorkspaceError("context hash mismatch")
        documents.append(ContextDocument(spec, content))
    return tuple(documents)


def validate_allowed_changes(request: RunRequest, root: Path) -> dict[str, AllowedChange]:
    result: dict[str, AllowedChange] = {}
    context_hashes = {item.path: item.sha256 for item in request.context.files}
    for change in request.allowed_changes:
        if change.operation == "create":
            path = contained_path(root, change.path, leaf_may_not_exist=True)
            if path.exists():
                raise WorkspaceError("create target already exists")
            if _is_ignored(root, change.path):
                raise WorkspaceError("create target is ignored by Git")
        else:
            path = contained_path(root, change.path)
            if not _is_tracked(root, change.path):
                raise WorkspaceError("modify target is not tracked")
            try:
                info = path.stat()
                data = path.read_bytes()
            except OSError as exc:
                raise WorkspaceError("modify target cannot be read") from exc
            if not stat.S_ISREG(info.st_mode) or b"\x00" in data:
                raise PolicyError("editable target must be a text regular file")
            try:
                data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise PolicyError("editable target must be UTF-8") from exc
            digest = sha256_bytes(data)
            if digest != change.before_sha256 or context_hashes.get(change.path) != digest:
                raise WorkspaceError("edit precondition mismatch")
        result[change.id] = change
    return result


def capture_rollback_files(
    root: Path,
    changes: tuple[AllowedChange, ...],
) -> RollbackCheckpoint:
    snapshots: list[RollbackFile] = []
    temporary: tempfile.TemporaryDirectory[str] | None = None
    try:
        if any(change.operation == "modify" for change in changes):
            temporary = tempfile.TemporaryDirectory(
                prefix=".forgehand-rollback-",
                dir=root.parent,
            )
        for index, change in enumerate(changes):
            if change.operation == "create":
                snapshots.append(RollbackFile(change.path, "create", None))
                continue
            if temporary is None:
                raise WorkspaceError("rollback checkpoint is unavailable")
            path = contained_path(root, change.path)
            backup = Path(temporary.name) / str(index)
            os.link(path, backup, follow_symlinks=False)
            info = backup.stat()
            if (
                not stat.S_ISREG(info.st_mode)
                or change.before_sha256 is None
                or sha256_bytes(backup.read_bytes()) != change.before_sha256
            ):
                raise WorkspaceError("rollback checkpoint does not match precondition")
            snapshots.append(RollbackFile(change.path, "modify", backup))
    except (OSError, WorkspaceError) as exc:
        if temporary is not None:
            temporary.cleanup()
        if isinstance(exc, WorkspaceError):
            raise
        raise WorkspaceError("rollback checkpoint could not be captured") from exc
    return RollbackCheckpoint(tuple(snapshots), temporary)


def authorize_proposal(
    operations: tuple[EditOperation, ...],
    allowed: dict[str, AllowedChange],
    root: Path,
) -> None:
    for operation in operations:
        change = allowed.get(operation.id)
        if change is None or operation.path != change.path:
            raise PolicyError("proposal targets an unauthorized change")
        expected_operation = "create" if change.operation == "create" else "replace"
        if (
            operation.operation != expected_operation
            or operation.before_sha256 != change.before_sha256
        ):
            raise PolicyError("proposal violates an edit precondition")
        if "\x00" in operation.content:
            raise PolicyError("binary edits are forbidden")
        encoded = operation.content.encode("utf-8")
        if len(encoded) > 4_194_304:
            raise PolicyError("edit content is too large")
        path = contained_path(
            root, operation.path, leaf_may_not_exist=operation.operation == "create"
        )
        if operation.operation == "create":
            if path.exists():
                raise WorkspaceError("create target appeared")
        else:
            if sha256_bytes(path.read_bytes()) != operation.before_sha256:
                raise WorkspaceError("replace precondition changed")


def _atomic_write(
    path: Path,
    content: bytes,
    mode: int,
    metadata: FileMetadata | None = None,
) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".forgehand-", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            if metadata is not None:
                current = os.fstat(stream.fileno())
                if current.st_uid != metadata.uid or current.st_gid != metadata.gid:
                    os.fchown(stream.fileno(), metadata.uid, metadata.gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(mode))
            if metadata is not None:
                for name, value in metadata.xattrs:
                    os.setxattr(stream.fileno(), name, value)
                current = os.fstat(stream.fileno())
                current_xattrs = tuple(
                    (name, os.getxattr(stream.fileno(), name))
                    for name in sorted(os.listxattr(stream.fileno()))
                )
                if (
                    current.st_uid != metadata.uid
                    or current.st_gid != metadata.gid
                    or stat.S_IMODE(current.st_mode) != metadata.mode
                    or current_xattrs != metadata.xattrs
                ):
                    raise InternalError("atomic edit metadata changed")
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary_path.unlink(missing_ok=True)
        raise


def apply_operations(
    root: Path, operations: tuple[EditOperation, ...]
) -> tuple[dict[str, str], ...]:
    changed: list[dict[str, str]] = []
    for operation in operations:
        path = contained_path(
            root, operation.path, leaf_may_not_exist=operation.operation == "create"
        )
        metadata = _file_metadata(path) if operation.operation == "replace" else None
        mode = metadata.mode if metadata is not None else 0o644
        encoded = operation.content.encode("utf-8")
        try:
            _atomic_write(path, encoded, mode, metadata)
        except OSError as exc:
            raise InternalError("atomic edit failed") from exc
        changed.append({"id": operation.id, "sha256": sha256_bytes(encoded)})
    return tuple(changed)


def verify_scope(root: Path, allowed_paths: set[str]) -> set[str]:
    changed = _changed_paths(root)
    if not changed.issubset(allowed_paths):
        raise SafetyViolation("out-of-scope Git changes detected")
    with _isolated_index(root) as index_file:
        staged = _git(
            root,
            "diff",
            "--cached",
            "--quiet",
            "HEAD",
            "--",
            check=False,
            index_file=index_file,
        )
    if staged.returncode not in {0, 1}:
        raise SafetyViolation("Git index verification failed")
    if staged.returncode == 1:
        raise SafetyViolation("validation changed the Git index")
    for relative in changed:
        try:
            path = contained_path(root, relative)
            info = path.stat()
            data = path.read_bytes()
        except (OSError, WorkspaceError) as exc:
            raise SafetyViolation("changed file is unavailable") from exc
        if not stat.S_ISREG(info.st_mode) or b"\x00" in data:
            raise SafetyViolation("changed file is not text")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SafetyViolation("changed file is not UTF-8") from exc
    return changed


def verify_revision(root: Path, expected_revision: str) -> None:
    try:
        actual = _git(root, "rev-parse", "HEAD").stdout.decode("ascii").strip()
    except UnicodeError as exc:
        raise SafetyViolation("validation changed Git revision state") from exc
    if actual != expected_revision:
        raise SafetyViolation("validation changed the Git revision")


def rollback(
    root: Path,
    base_revision: str,
    checkpoint: RollbackCheckpoint,
) -> bool:
    """Restore authorized files without mutating Git administrative state."""

    succeeded = False
    try:
        verify_revision(root, base_revision)
        for snapshot in checkpoint.files:
            path = contained_path(root, snapshot.path, leaf_may_not_exist=True)
            if snapshot.operation == "create":
                if path.exists():
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode):
                        return False
                    path.unlink()
                    directory_fd = os.open(path.parent, os.O_RDONLY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                continue
            if snapshot.backup is None:
                return False
            backup_info = snapshot.backup.lstat()
            if not stat.S_ISREG(backup_info.st_mode):
                return False
            os.replace(snapshot.backup, path)
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        verify_revision(root, base_revision)
        succeeded = not _changed_paths(root)
    except (InternalError, OSError, SafetyViolation, WorkspaceError):
        succeeded = False
    finally:
        try:
            checkpoint.discard()
        except OSError:
            succeeded = False
    return succeeded
