# Privacy Policy — APUS Reflex Worker Plugin

Effective date: 2026-12-09

## 1. Local-First Processing

APUS Reflex Worker runs a local daemon (`reflexd`) on your machine using a private Unix domain socket (`0600`) and stores session state, audit logs, and preference rules locally in `~/.config/apus-reflex/` (`0700` directory, `0600` token/rules files).

- Approximately 90% of routine tool invocations (ordinary reads, searches, non-sensitive edits, and safe commands) are handled locally in under 1 ms and **never leave your machine**.
- Deterministic hard-redline command checks are evaluated 100% locally.

## 2. Data Sent to the Reflex Decision Endpoint

When a high-sensitivity event triggers a Reflex Pulse (such as `Stop` completion verification, sensitive test/API edits, suspicious shell commands, repeating error loops, or an explicitly invoked `reflex_decide` MCP call), the plugin sends a minimal structured JSON context to the configured endpoint (default: `https://aihub-v2.apusapps.com/v1/systemone`):

- Task goal, explicit prompt constraints, and expected/verified check names
- Truncated edit snippets (up to 1,200 characters) or command strings (up to 800 characters)
- Truncated failure excerpts (up to 320 characters per recent failure)
- Explicitly requested project-relative files when calling `reflex_decide`

## 3. Automatic Secret Scrubbing & File Exclusions

Before any payload is transmitted:

- `runtime/security.py` recursively redacts Bearer tokens, API keys (`sk-*`, `ghp_*`, `hf_*`, AWS keys, Slack tokens, `api_key=...`), PEM private keys, and dictionary keys containing `api_key`, `token`, `secret`, `password`, or `authorization`.
- `read_project_file` enforces `O_NOFOLLOW` symlink rejection, workspace root confinement, and a denylist blocking `.env*`, `.ssh`, `.aws`, `.kube`, `.gnupg`, `.netrc`, `auth.json`, `id_rsa`/`id_ed25519`, `*.pem`, `*.key`, and `*.token`.

## 4. Self-Hosted / Zero-External-Traffic Option

You can route all decision traffic to your own private Reflex server by setting `REFLEX_ENDPOINT` (or `~/.config/apus-reflex/config.json`). Removing your API key disables all outbound model calls while keeping local redline protection active.

## 5. Contact

For privacy questions or data inquiries, please open an issue at <https://github.com/APUS-AI-Lab/apus-reflex-plugin/issues>.
