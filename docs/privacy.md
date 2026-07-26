# Privacy design

Forgehand accepts only this exact privacy policy:

```json
{
  "mode": "local_only",
  "network": "provider_loopback_only",
  "remote_endpoints": "deny",
  "telemetry": "deny",
  "secret_inputs": "reject",
  "protocol_output": "metadata_only"
}
```

Task text, criteria, and explicit source context exist in process memory only
long enough to serve the run. Forgehand does not retain sessions, prompts,
completions, diffs, reasoning, summaries, analytics, telemetry, or evaluation
records. Inputs matching known token, credential, private-key, or conformance
marker forms are rejected before use; secret forms discovered in explicit
context are refused before model contact.

Only the configured model service receives content. Built-in providers allow
only `localhost` or literal loopback HTTP(S), verify resolved addresses, reject
URL credentials, disable ambient proxies, and refuse redirects. Ollama and
OpenAI-compatible servers remain separate trust boundaries and must be
configured not to retain requests.

Validation has no network access under Linux seccomp. Its writes are confined
under Linux Landlock ABI 3 or newer to a temporary HOME/TMPDIR, which is deleted
after the check; requiring ABI 3 ensures truncation is mediated. The worktree
is read-only and reads outside the worktree, fixed runtime/library roots, and
temporary directory are denied. Validation output is streamed through bounded
in-memory capture, hashed, and discarded. Raw output never appears in the
protocol.

Events contain operational metadata such as opaque ids, authorized paths,
hashes, counts, timings, token usage, exit codes, and fixed classifications.
That metadata may reveal workflow shape. Callers control its retention and
should not place sensitive content in identifiers or paths.
