# Forgehand

Forgehand is a small local-only code worker for orchestrators that speak
`local-worker/v1`. It gives a configured local language model an explicit task,
explicit UTF-8 context files, and an explicit write scope. It applies an exact
JSON proposal, runs confined validation, and leaves a successful candidate in
the Git worktree for the caller to inspect.

Forgehand is not an autonomous agent platform. It does not scan a repository
for context, run model-supplied commands, load provider plugins, retain prompts,
expose reasoning, or contact non-loopback model endpoints.

The canonical protocol and black-box conformance suite are published by
[Codex Chief of Staff](https://github.com/akovanda/codex-chief-of-staff).
Forgehand is an independent worker implementation; its CI runs the upstream
suite at the exact reviewed revision
[`6c6478d9fd013032b3e30d2c0878057d33ebf9ee`](https://github.com/akovanda/codex-chief-of-staff/tree/6c6478d9fd013032b3e30d2c0878057d33ebf9ee/conformance/local-worker-v1).

## Install

Forgehand requires Python 3.11 or newer. Runtime code uses only the standard
library.

```console
python -m pip install .
forgehand --version
forgehand doctor
```

For development:

```console
python -m pip install -e '.[dev]'
pytest
```

## Configure a local provider

The only configuration file is `~/.config/forgehand/config.toml`. It must
contain exactly one provider table and must not contain credentials:

```toml
[provider]
name = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5-coder:7b"
```

`name` may be `ollama` or `openai-compatible-local`. Endpoints must use HTTP(S)
on `localhost` or a literal loopback address. Redirects are refused. The
OpenAI-compatible provider calls `/v1/chat/completions`.

## Protocol commands

```console
forgehand capabilities --protocol local-worker/v1
forgehand run --protocol local-worker/v1 < request.json
```

`capabilities` writes exactly one JSON object. `run` reads exactly one strict
JSON request and writes only newline-delimited JSON events. The last
`run.finished` event is authoritative.

| Exit | Meaning |
| ---: | --- |
| 0 | success; candidate changes remain |
| 10 | refusal, precondition/validation failure, or budget exhaustion |
| 20 | invalid protocol request |
| 30 | internal worker or safety failure |
| 130 | cancellation |

Every non-success after clean-worktree preflight performs all-or-nothing
rollback when needed. Forgehand never resets a workspace that was already dirty
or at the wrong revision.

## Request shape

V1 rejects unknown fields at every level. Hashes are lowercase full hashes,
paths are normalized POSIX paths relative to the canonical Git root, and
validation commands are argument arrays, not shell text.

```json
{
  "protocol": "local-worker/v1",
  "request_id": "opaque-request-id",
  "run_id": "opaque-run-id",
  "task": {
    "instruction": "Make the explicitly requested change.",
    "acceptance_criteria": [
      {
        "id": "criterion-1",
        "description": "The synthetic check passes."
      }
    ]
  },
  "repository": {
    "kind": "git",
    "worktree": "/absolute/canonical/git/root",
    "base_sha": "0000000000000000000000000000000000000000",
    "isolated": true,
    "require_clean": true
  },
  "context_files": [
    {
      "path": "src/example.py",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "purpose": "The only implementation file needed for this task."
    }
  ],
  "write_scope": {
    "create": [
      {
        "path": "tests/test_example.py",
        "precondition": {"state": "absent"}
      }
    ],
    "modify": [
      {
        "path": "src/example.py",
        "precondition": {
          "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        }
      }
    ]
  },
  "validations": [
    {
      "id": "check-1",
      "argv": ["python3", "-m", "unittest"],
      "cwd": ".",
      "timeout_ms": 60000
    }
  ],
  "budgets": {
    "wall_time_ms": 300000,
    "max_files_changed": 2,
    "max_bytes_written": 1048576,
    "max_events": 100,
    "max_event_bytes": 65536
  },
  "atomicity": {
    "mode": "all_or_nothing",
    "rollback_on_failure": true
  },
  "privacy": {
    "mode": "local_only",
    "network": "provider_loopback_only",
    "remote_endpoints": "deny",
    "telemetry": "deny",
    "secret_inputs": "reject",
    "protocol_output": "metadata_only"
  }
}
```

A modify target must also appear in `context_files` with the same current
SHA-256. A create target must not exist. The private model proposal must match
the derived operation id, path, operation, and precondition exactly.

See [the protocol reference](docs/protocol.md), [privacy design](docs/privacy.md),
and [threat model](docs/threat-model.md) before embedding Forgehand. The
`examples/synthetic-repo` directory contains only invented material.

## Implementation map

The worker separates model output from permission to change a repository:

| Path | Responsibility |
| --- | --- |
| [`schema.py`](src/forgehand/schema.py) | Validate the closed request and proposal contracts before acting on them |
| [`workspace.py`](src/forgehand/workspace.py) | Check Git state, authorized paths and file hashes; apply changes and restore the baseline on failure |
| [`engine.py`](src/forgehand/engine.py) | Coordinate the run lifecycle, bounded retries, cancellation and terminal events |
| [`provider.py`](src/forgehand/provider.py) | Contact the configured loopback model endpoint |
| [`validation.py`](src/forgehand/validation.py) | Run the allowed checks with Linux filesystem/network restrictions and process-group timeouts |
| [`tests/`](tests/) | Exercise synthetic worktrees, fake providers, failure paths and protocol conformance |

Start with the [protocol lifecycle](docs/protocol.md), then follow a request
through `engine.py`. The [threat model](docs/threat-model.md) describes what the
validation restrictions do and do not protect. Fixture tests check the worker
implementation; they do not establish model quality or benchmark speedups.

## Security boundary

Forgehand requires Linux seccomp and Landlock ABI 3 or newer for validations,
so file truncation is always mediated. V1 accepts only the fixed
`python3 -m unittest ...` command family, denies validation network access,
makes the worktree read-only, and permits writes only in a disposable temporary
home.
Reads are limited to the worktree, fixed runtime/library roots, and temporary
home, but all worktree files remain readable and same-user signals are not
confined. Use a dedicated account or stronger external sandbox for hostile
repositories.

Forgehand is licensed under GPL-3.0-only. See `LICENSE`.
