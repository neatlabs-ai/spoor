# Changelog

## 0.2.2 - 2026-12-05
Edge-case and ease-of-use round:
- **Fixed:** generic sign-in exports (time, IP, user, result), the shape the AD FS guide recommends, were read as audit
  records, so sprays in them went unchecked. They are now sign-ins.
- **Fixed:** UTF-16 CSVs (Excel "Unicode text") and semicolon / tab / pipe-delimited CSVs read 0 events.
- **New:** `.zip` input for logs and content (safe unpacking: random names, size / count / compression-ratio caps,
  nested archives skipped, cleaned up after).
- **New:** prompt-injection scanning of `.pdf` and `.docx`; Word text formatted hidden, white or tiny is flagged.
  Outlook `.msg` explains how to save as `.eml` instead of silently scanning nothing.
- **New:** content-only scans in the app; relative times (`--since 7d`, `12h`, `yesterday`).
- **Scoring:** a genuine password spray (not a typo storm) now lands a source at "suspicious" on its own.
  IPv6 sources are scored per /64, since attackers rotate addresses inside one.
- **Friendlier:** clear messages for empty files, damaged .gz, bad `--since/--until/--map`, unwritable output folders and
  Ctrl+C; settings files accept `//` comments and trailing commas; findings list pages in hundreds.

## 0.2.1 - 2026-12-05
From a practitioner-style review on a realistic, noisy day of logs:
- **Fixed:** Microsoft Entra sign-in CSV exports with locale dates ("12/7/2026, 1:05:22 PM") read 0 events. All locale formats now parse.
- **Fixed:** MFA / consent prompts (Entra 50074, 50076 and others; Okta CHALLENGE) were counted as failed sign-ins.
- **Fixed:** a single very busy source (300k requests) could take minutes. Windowed detectors are now one pass: seconds.
- **Fixed:** `spoor serve` crashed when the port was busy; it now picks the next free port.
- **Less noise:** office typo storms after password changes, app token-refresh retries, self-declared crawlers and
  monitors, organization-wide AI use (new LLM002 context line), and allowlisted provisioning scripts.
- **Clearer:** CLI summary shows how each file was read, warnings, the bottom line, blind spots and grouped spray clusters;
  commands listed in first-run order; calmer actions when nothing else is suspicious.
- **Windows installer:** no cmd.exe quoting, skips the Microsoft Store python stub, and re-running it upgrades cleanly.

## 0.2.0 - 2026-12-05
**Real-world logs**
- Proxy-aware: finds the real client behind load balancers, CDNs and reverse proxies (X-Forwarded-For, CF-Connecting-IP,
  True-Client-IP), auto-detects a load balancer, and warns when forwarded-for logging is missing. Forwarded-for headers from
  untrusted public peers are ignored.
- New formats: AWS ALB, Cloudflare, Azure Front Door / Application Gateway, Okta System Log, Microsoft 365 Unified Audit Log.
- Per-file diagnostics (how each file was read, fields found, skipped records, unused columns, warnings), `spoor inspect`,
  and column mapping (`--map`, settings `field_map`).
- Time window (`--since` / `--until`).

**Clearer results**
- Bottom line, prioritized actions (now / soon), and "What SPOOR couldn't see" blind-spot callouts.
- Attack storylines: each high-scoring source step by step, mapped to attack stages, with a "why this score" breakdown.
- Distributed-spray IPs grouped into one row.

**Exports**
- PDF, Word, Excel, Markdown, STIX 2.1, CSV, JSON and an IP review list, in full (TLP:AMBER) or share-safe (TLP:GREEN) form,
  from the app's Export menu or `--formats`.

**Usability**
- One settings file (`spoor init`): sensitivity presets (quiet / balanced / thorough), trusted proxies, allowlist,
  field map, thresholds. The older allowlist file still works.
- In-app Help & quick start with log-source guides, FAQ and glossary; `spoor guide`.
- Hunt settings panel in the app; export menus on every hunt; jump navigation and a "How to read this report" guide.

**Security**
- Export-specific output hardening (PDF markup escaping, Excel formula-as-text, control-character stripping).
- Share-safe exports always render from redacted data. Explicit definition of internal address space.
- Tests for every format against hostile input and for share-safe leakage across all exports.

## 0.1.0 - 2026-12-05
- First release. 17 log detectors and 5 prompt-injection checks mapped to FBI FLASH-20261113-001
  and IC3 PSA I-120526-PSA.
- Parsers for combined, IIS W3C (ADFS/EWS), Entra sign-ins, proxy/DNS, audit, and generic JSON/CSV (+ .gz).
- Self-contained HTML report (full and share-safe), JSON and formula-safe CSV export.
- Loopback-only web UI with access key, CSRF and Host checks; uploads deleted after each hunt.
- Indicator importer for saved PSA/FLASH pages (txt/html/pdf) with provenance hashing.
- Sigma, Sentinel KQL and Splunk SPL hunt pack.
- Synthetic demo campaign using documentation-only addresses.
