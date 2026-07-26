# Security policy

## Reporting

Please report vulnerabilities privately to the repository maintainers through
the hosting platform's private vulnerability-reporting feature. Do not include
real secrets, proprietary source, prompts, or task data in a report. A minimal
synthetic reproduction is preferred.

The maintainers will acknowledge a report when practical, validate it against a
supported Python release, and coordinate a fix and disclosure. Public issues are
appropriate for ordinary correctness bugs that do not expose data or cross a
security boundary.

## Supported versions

Forgehand is pre-1.0 software. Security fixes are provided for the newest
released minor version. Users should upgrade promptly and review the candidate
worktree before accepting any successful run.

## Boundary and deployment guidance

Forgehand enforces loopback-only model egress, explicit context, exact edit
allowlists, a clean Git baseline, path and symlink containment, and rollback on
non-success. Validation is limited to `python3 -m unittest`, denied network
syscalls by Linux seccomp, and confined by Linux Landlock to read-only access
to the worktree and runtime libraries plus writable access to a disposable
temporary home. The seccomp policy also denies file metadata mutation.
Forgehand refuses validation when those kernel controls are unavailable.

This is not complete process isolation: validations can read the whole
worktree, consume resources within their timeout, and signal same-user
processes. Run Forgehand as a low-privilege user in a disposable worktree when
inputs are not fully trusted. Never place credentials in the config, request,
or repository. See `docs/threat-model.md` for the complete model.
