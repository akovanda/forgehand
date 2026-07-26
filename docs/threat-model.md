# Threat model

## Assets and goals

Forgehand protects source and task content from protocol logs and non-loopback
model egress, protects a clean Git worktree from undeclared model or validation
writes, and makes outcomes machine-readable without content disclosure. Model
output and protocol input are treated as hostile. The configured local
provider, Python, Git, kernel, and request producer remain trusted boundaries.

## Controls

| Threat | Control |
| --- | --- |
| Model reads unrelated files | only request-listed, hash-verified context is read |
| Provider sends content remotely | loopback-only endpoints, resolution checks, no proxies or redirects |
| Path traversal or Git metadata edit | normalized paths, `.git` exclusion, canonical containment |
| Symlink escape or binary replacement | component `lstat`, regular UTF-8 checks, NUL rejection |
| Stale or dirty baseline | exact full `HEAD` and clean tracked/staged/untracked preflight |
| Unauthorized model edit | closed JSON proposal and exact operation/path/hash match |
| Partial writes or mode changes | same-directory atomic replace, `fsync`, mode verification |
| Validation shell injection | fixed `python3 -m unittest` argv family, no shell/environment |
| Validation network exfiltration | seccomp denies network syscalls |
| Validation reads host credentials | Landlock ABI 3+ permits reads only from worktree, runtime roots, and temporary home |
| Validation mutates any worktree file | Landlock ABI 3+ denies content writes and truncation; seccomp denies metadata mutation syscalls |
| Hanging child or large output | bounded streaming digest, timeout, process-group escalation |
| Revision or scope changes | repeated Git scope, index, mode, and `HEAD` verification |
| Failure leaves candidate state | all-or-nothing rollback to the verified base |
| Content leaks in output | closed metadata events, fixed summaries, no exception/raw output text |

## Limitations

Landlock ABI 3 or newer permits reads only from the worktree, fixed
runtime/library roots, and the disposable temporary home. ABI 1 and 2 are
refused because they cannot mediate file truncation. A validation can still
read every worktree file, consume resources within its timeout, and signal
same-user processes. Seccomp and Landlock are Linux-specific; Forgehand refuses
V1 validation rather than advertising it when either is unavailable. Use an
external container or stronger sandbox for hostile repositories.

The local model server can retain its prompt and is responsible for its own
plugins, logs, and process isolation. Loopback HTTPS does not itself prove
server identity.

Unrelated same-user processes remain outside the worker's sandbox. Host-level
races are reduced by hash checks, atomic replacement, and repeated Git
verification, not eliminated. An isolated disposable worktree is required by
the protocol and remains the recommended operational boundary.
