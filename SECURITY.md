# Security policy

SPOOR processes sensitive, attacker-influenced data, so we take its own security seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security tab → Report a vulnerability** on this repository. Include steps to
reproduce and the version (`spoor --version`). We aim to acknowledge within 3
business days.

## What counts

- Code or markup from log or content files executing in a report or the web UI
- Data leaving the machine, or the web UI being reachable from another host
- Secrets surviving the always-on scrubbing, or share-safe mode leaking
  usernames / internal addresses
- Crashes or resource exhaustion from crafted input that bypass the size caps

## Design commitments

- No network connections from SPOOR itself (no telemetry, no update checks, no model calls)
- Loopback-only web UI with an access key, CSRF protection and Host checks
- Hash-pinned Content-Security-Policy with no `unsafe-inline` on every page
- Every export format hardened against hostile log content (markup escaping, formulas stored as text, control characters stripped)
- Small, well-known dependencies: Flask, reportlab, openpyxl, python-docx (plus optional pypdf and waitress), watched by Dependabot
- CI runs the test suite (including hostile-input tests) and `pip-audit` on every change
