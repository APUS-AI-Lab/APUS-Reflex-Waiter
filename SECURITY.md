# Security Policy — APUS Reflex Worker Plugin

## Security Model

1. **Deterministic Safety Floor**: High-risk commands (`git push --force`, `rm -rf`, `docker run`, `runpodctl`, credential exfiltration, destructive SQL) are blocked deterministically by local regex rules and can never be overridden by model probabilities.
2. **4-Gate Admission & Circuit Breaker**: Automatic `AskUserQuestion` answering requires all 4 gates (confirmed active rule, supported host, high confidence + low exception probability + low risk score, and idempotency). A single human override immediately degrades the rule to `degraded_to_advise`.
3. **Strict Credential Hygiene**: Token files in `~/.config/apus-reflex/endpoint.token` must be owned by the current user and have `0600` permissions; group- or world-readable files are rejected.
4. **No Shell Interpolation**: Desktop notifications (`osascript` on macOS, `notify-send` on Linux) pass arguments via `argv` without shell invocation.
5. **Fail-Open Availability**: Errors, timeouts, or daemon restarts return `{}` rather than blocking host agents.

## Reporting a Vulnerability

Please **do not** open a public issue with exploit details or credentials. Report security issues privately via GitHub Security Advisories at:

<https://github.com/APUS-AI-Lab/apus-reflex-plugin/security/advisories/new>
