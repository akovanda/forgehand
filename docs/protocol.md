# `local-worker/v1` protocol

Forgehand implements the canonical, closed `local-worker/v1` process protocol
published by
[Codex Chief of Staff](https://github.com/akovanda/codex-chief-of-staff/tree/6c6478d9fd013032b3e30d2c0878057d33ebf9ee/protocol/local-worker/v1).
CI checks Forgehand with that same immutable revision of the canonical
[black-box conformance suite](https://github.com/akovanda/codex-chief-of-staff/tree/6c6478d9fd013032b3e30d2c0878057d33ebf9ee/conformance/local-worker-v1).

## Transport and negotiation

`forgehand capabilities --protocol local-worker/v1` writes exactly one JSON
capability object. `forgehand run --protocol local-worker/v1` reads exactly one
UTF-8 JSON request from stdin and writes compact NDJSON events to stdout.
Duplicate keys, non-finite numbers, unknown fields, missing fields, and values
outside the advertised limits are rejected.

An invalid phase-one request produces exactly one `protocol.error` event, with
no request or run identifiers, and exits 20. Once a request is accepted,
`run.finished` is the authoritative terminal event.

## Canonical request

The top-level fields are exactly:

```text
protocol, request_id, run_id, task, repository, context_files, write_scope,
validations, budgets, atomicity, privacy
```

- `protocol` is the literal `local-worker/v1`.
- `request_id` and `run_id` are bounded opaque identifiers.
- `task` contains `instruction` and a nonempty array of exact
  `{id, description}` acceptance-criterion objects.
- `repository` is exactly
  `{kind:"git", worktree, base_sha, isolated:true, require_clean:true}`.
- `context_files` contains exact `{path, sha256}` objects with an optional
  `purpose`.
- `write_scope` contains `create` and `modify` arrays. Create preconditions are
  `{"state":"absent"}`; modify preconditions contain the current `sha256`.
- `validations` is a nonempty array of `{id, argv, cwd, timeout_ms}`.
- `budgets` contains `wall_time_ms`, `max_files_changed`,
  `max_bytes_written`, `max_events`, and `max_event_bytes`.
- `atomicity` is exactly
  `{"mode":"all_or_nothing","rollback_on_failure":true}`.
- `privacy` is the exact fixed policy documented in
  [privacy.md](privacy.md).

Paths are normalized POSIX paths relative to the canonical Git root. A modify
target must also be explicit context with the same SHA-256. Write paths must be
unique and may not be case aliases or parent/child aliases. V1 accepts only the
narrow `python3 -m unittest ...` validation family; inline code, stdin scripts,
shells, arbitrary script paths, and request environments are refused before
model contact.

## Preflight

Before model contact, Forgehand verifies the canonical Git root, exact full
`HEAD`, clean tracked/staged/non-ignored-untracked state, every context hash and
UTF-8 file, and every create/modify precondition. It does not search the
repository to supply model context.

## Private model proposal

The configured provider receives the task, authorized operations, and only the
explicit context. It must return one exact JSON object:

```json
{
  "type": "edit.proposal",
  "operations": [
    {
      "id": "change-0",
      "operation": "replace",
      "path": "relative/file.txt",
      "before_sha256": "full-lowercase-sha256",
      "content": "complete replacement content"
    }
  ]
}
```

For create, `before_sha256` is `null`. The internal id, path, operation, and
precondition must match the authorized operation exactly. Markdown, patches,
commands, binary content, extra fields, and extra text are refused. At most one
ordinary retry is made.

## Apply and validate

Candidate files use same-directory temporary files, `fsync`, and atomic rename;
existing ownership, permission bits, and no-follow extended attributes are
preserved. Git-visible scope and `HEAD` are rechecked after apply and after each
validation.

Validations execute without a shell or request environment, in a new POSIX
process group. On supported Linux hosts, seccomp denies network syscalls and
Landlock ABI 3 or newer allows reads only from the worktree and fixed
runtime/library roots, makes the worktree read-only, mediates truncation, and
permits writes only in a disposable HOME/TMPDIR. Forgehand refuses validation
when either kernel control is unavailable. Output is incrementally hashed and
bounded; raw output is never a protocol field.

Cancellation and validation timeout stop the process group with SIGINT, then
SIGTERM, then SIGKILL. Every non-success after accepted clean-worktree preflight
performs the declared all-or-nothing rollback when needed.

## Events and exit codes

Every accepted-run event has `protocol`, `event`, `event_id`, `sequence`, and
`run_id`; `run.started` also has `request_id`. Event types are `run.started`,
`file.changed`, `validation.started`, `validation.finished`, `diagnostic`, and
`run.finished`.

`run.finished` includes status, exit code, fixed summary, final created/modified
metadata, validation metadata, rollback state, usage counts, redaction counts,
and a fixed error object on failure. Paths and hashes are metadata; task text,
source, diffs, prompts, completion prose, raw validation output, reasoning,
environment values, and exception text are never emitted.

| Exit | Terminal status class |
| ---: | --- |
| 0 | `succeeded` |
| 10 | `refused`, `precondition_failed`, `validation_failed`, or `budget_exhausted` |
| 20 | `protocol_error` |
| 30 | `internal_error` |
| 130 | `cancelled` |
