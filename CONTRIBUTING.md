# Contributing

Contributions should keep Forgehand small, auditable, offline-testable, and
compatible with `local-worker/v1`.

1. Create a focused branch and use only synthetic repositories and data.
2. Install development dependencies with `python -m pip install -e '.[dev]'`.
3. Add or update tests for success, failure, rollback, and redaction behavior.
4. Run `pytest` and `python -m build`.
5. Inspect the complete diff for content-bearing protocol output or expanded
   network/filesystem authority.

Runtime dependencies are not accepted without a compelling security and
maintenance rationale. Provider implementations must be built in, use standard
library HTTP, reject non-loopback endpoints and redirects, and never require a
credential. Dynamic provider loading is out of scope.

Changes to event fields, request fields, exit meanings, rollback behavior, or
the model edit schema are protocol changes. V1 parsers must continue rejecting
unknown fields; do not silently widen the contract.

By contributing, you agree that your contribution is licensed under
GPL-3.0-only.
