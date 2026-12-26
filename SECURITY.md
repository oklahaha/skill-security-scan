# Security Policy

## Reporting a Vulnerability or Scanner Bypass

If you find a security vulnerability in `skill-security-scan` (for example, a command injection, symlink escape, host-secret exposure, or a reliable static/semantic audit bypass that could put users at risk), please report it privately through GitHub's **"Report a vulnerability"** feature under the repository's **Security** tab rather than opening a public issue.

## Report Guidelines

- Include minimal, **inert** proof-of-concept inputs only. Never submit live malware or real credentials.
- Use reserved host names ending in `.invalid` (RFC 2606) and documentation IP ranges (`203.0.113.0/24`, RFC 5737).
- Describe the target OS, Python version, and agent environment (e.g., Claude Code, Codex, Antigravity) where relevant.

## Scope

This project is a defensive static and semantic auditing tool. Findings in scope include:

- Execution of untrusted target code, hooks, or Git filters during auditing
- Path traversal, symlink escapes, archive bombs, or disclosure of host secrets
- Static scanner evasions, parser differentials, or evidence-framing bypasses
- Inventory baseline bypasses or silent failures

## If private reporting is unavailable

Contact the maintainer through a private channel listed on their GitHub profile. If none is available,
open an issue asking for a private reporting channel. Omit technical details, evidence files and personal information.

Before publishing a release, maintainers should [enable private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)
and verify the reporting link from an account without maintainer access.

## Handling evidence

Evidence and response files can contain confidential code or personal information. Keep them outside version control
in a private directory. Do not upload them to public issue trackers or unapproved model providers. Use synthetic test
data for reproductions. Disclose the smallest affected version, audit scope and expected outcome you can establish.
