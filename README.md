<div align="center">

# SPOOR

**Find the tracks an AI attack framework leaves in your logs.**

Free, open-source, local-only hunting for the agentic ("super intelligence") attacks
described in FBI FLASH-20261113-001 and IC3 PSA I-120526-PSA.

[Quick start](docs/QUICKSTART.md) · [Where to find logs](docs/LOG-SOURCES.md) · [Detections](docs/DETECTIONS.md) · [FAQ](docs/FAQ.md) · [Security](SECURITY.md)

![SPOOR report: bottom line and priority actions](docs/img/report-summary.png)

</div>

## What it does

SPOOR reads the logs you already have (sign-ins, web servers, load balancers, proxies, audit logs) and looks for the machine-speed behavior of ARTEX-style agent frameworks. It also checks the emails, tickets and invoices your AI assistants read for hidden prompt-injection instructions. Then it tells you, in plain English, what happened, how sure it is, and what to do first.

- **Built from the FBI alerts.** 17 log detectors and 5 prompt-injection checks, each traced to a behavior in the FLASH or the PSA: `artex` user agents and the switch to "authorized scanner" disguises, sub-second retries, password spraying through rotating proxies, ADFS / Azure AD B2C / EWS login testing, Oracle HCM schema harvesting, numbered accounts created in seconds, hijacked service accounts, and servers calling LLM APIs.
- **Explains itself.** A bottom line, prioritized actions, and an attack storyline for every high-scoring source, showing each step in order with its attack stage and a line-by-line "why this score".
- **Honest about blind spots.** Every report lists the log types you didn't provide and what that means you can't rule out.
- **Handles real-world logs.** It finds the real client behind load balancers and CDNs, recognizes a dozen log formats automatically, and has an `inspect` command and per-file diagnostics for anything unusual.
- **Professional exports.** PDF, Word, Excel, Markdown, STIX 2.1, CSV, JSON and an IP review list, all available in full or share-safe form.
- **Private and safe by design.** Nothing leaves the computer, attacker-controlled text is treated as hostile everywhere, and SPOOR never blocks, scans or contacts anything.

## Install

**Windows (one line).** Download the release zip to your Downloads folder, then paste into PowerShell:

```powershell
Expand-Archive "$env:USERPROFILE\Downloads\SPOOR-0.2.2.zip" C:\NEATLABS -Force; powershell -ExecutionPolicy Bypass -File C:\NEATLABS\SPOOR\install.ps1
```

This installs SPOOR in `C:\NEATLABS\SPOOR` with its own private Python environment (no admin rights needed) and puts a **SPOOR** shortcut on your desktop.

**macOS / Linux / anywhere with Python 3.10+:**

```bash
pipx install git+https://github.com/neatlabs-ai/spoor
# or, in a virtual environment:  pip install "spoor[full] @ git+https://github.com/neatlabs-ai/spoor"
```

## Use it

```bash
spoor demo --open          # synthetic ARTEX-style campaign + sample report (all data invented)
spoor serve                # point-and-click app in your browser, on this computer only
spoor guide                # quick start + where to find each kind of log
spoor hunt ./logs --content ./mail-export --open
spoor hunt ./logs --formats pdf,xlsx,stix --share-safe -o reports/
```

<table>
<tr>
<td width="50%"><img src="docs/img/app.png" alt="SPOOR app"><br><sub>Drop files in, tune if you need to, run the hunt.</sub></td>
<td width="50%"><img src="docs/img/report-storyline.png" alt="Attack storyline"><br><sub>Every step a source took, in order, with the evidence behind it.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/pdf-report.png" alt="PDF report"><br><sub>Executive-ready PDF with TLP markings on every page.</sub></td>
<td width="50%"><img src="docs/img/help.png" alt="Help and quick start"><br><sub>Built-in help: quick start, log-source guides, FAQ, glossary.</sub></td>
</tr>
</table>

## Logs it reads

| Source | How |
|---|---|
| Microsoft Entra ID sign-ins (incl. service principals) | JSON or CSV download |
| Microsoft 365 Unified Audit Log | CSV export (AuditData column read automatically) |
| Okta System Log | CSV or JSON |
| IIS, Exchange EWS / OWA / Autodiscover | W3C logs as-is |
| Apache, Nginx | access logs, rotated `.gz` too |
| AWS ALB, Cloudflare, Azure Front Door / Application Gateway | native log exports |
| Egress proxy, firewall, DNS | CSV / JSON with source IP and destination host |
| Directory audit (accounts created) | Entra audit export, or SIEM CSV |
| Anything else | CSV (comma, semicolon, tab or pipe; UTF-8 or UTF-16) / JSON / JSON-lines; map unusual columns with `--map` |
| A folder or `.zip` of any of the above | unpacked safely, cleaned up after |
| Content for prompt injection | `.eml`, `.pdf`, `.docx` (flags hidden, white or tiny Word text), `.html`, `.txt`, `.md`, ticket or invoice `.csv` / `.json` |

Step-by-step export instructions for each one: [docs/LOG-SOURCES.md](docs/LOG-SOURCES.md) or `spoor guide <source>`.

## Exports

| Format | Best for |
|---|---|
| **Interactive HTML** | The full report. Works offline in any browser; nothing loads from the internet. |
| **PDF** | Leadership and clients. Cover page, executive summary, storylines, findings with evidence, appendix. |
| **Word (.docx)** | Editing before it goes out, with an *Analyst notes* section ready to fill in. |
| **Excel (.xlsx)** | Working the data: sources, storylines, findings, evidence, inputs on filterable sheets. |
| **Markdown** | Tickets, wikis, GitHub issues. |
| **STIX 2.1** | Threat-intel platforms (MISP, OpenCTI, Sentinel TI). External high-scoring sources only, with TLP marking. |
| **CSV / JSON** | SIEM import, scripting. |
| **IP review list** | A commented list of external IPs scoring 70+, for review before blocking. |

Every format is generated on your computer. Full-detail exports are marked **TLP:AMBER**; share-safe exports are marked **TLP:GREEN** and redacted the same way in every format.

## Safety, privacy and security by design

SPOOR handles raw security logs, so it treats them as both **sensitive** and **hostile**.

**Your data stays with you**
- No telemetry, update checks, cloud or AI calls. SPOOR makes no network connections at all.
- The app binds to `127.0.0.1` and refuses to listen on your network.
- Uploads go to a private temp folder and are **deleted as soon as the hunt finishes**. Reports live in memory until you press *Clear* or close SPOOR.
- Passwords, tokens, SAML assertions, codes and API keys found in URLs are **masked in every output, always**.
- **Share-safe mode** replaces usernames, internal IPs and your hostnames with one-way aliases. A random per-run salt is used and never stored, so aliases can't be reversed or linked across reports. Attacker IPs are kept because they are what others need.

**Log content is treated as hostile**
- Reports embed log data as escaped JSON and draw it with `textContent` only, under a hash-pinned Content-Security-Policy with `default-src 'none'` and no `unsafe-inline`.
- PDF text is XML-escaped before layout. Excel cells that look like formulas are stored as text. CSV cells are guarded against formula injection. Word and Excel strip control characters.
- The injection scanner never renders HTML, follows links or opens attachments.
- Parsers cap line length, decompressed size and file size, and never deserialize anything but plain text, CSV and JSON.

**The local app is locked down**
- It uses a random 256-bit access key, passed once in the launch link and then kept as an `HttpOnly`, `SameSite=Strict` cookie.
- A Host-header allowlist blocks DNS rebinding. Every form post needs a CSRF token and is checked against `Origin`.
- `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `no-store` caching and a locked-down `Permissions-Policy`.

**Smart defaults**
- **No IP addresses are bundled.** You import them from the alert you saved, with the source file's SHA-256 recorded. Private, reserved and documentation ranges are dropped.
- **Forwarded-for headers are trusted only from your own proxies.** A forged `X-Forwarded-For` from the internet is ignored.
- Indicators are **shown defanged** by default, and an indicator match alone can never mark a source as confirmed.
- **Allowlisted activity is marked suppressed, never hidden**, so an allowlist can't quietly blind you.
- **Detect only.** SPOOR never blocks, scans, probes or contacts any host, including attacker infrastructure.

Found a problem in SPOOR itself? See [SECURITY.md](SECURITY.md).

## Tuning

```bash
spoor init                                    # writes spoor-settings.json
spoor hunt ./logs --settings spoor-settings.json
```

```jsonc
{
  "sensitivity": "balanced",                 // quiet | balanced | thorough
  "trusted_proxies": ["10.0.0.0/8"],         // your load balancers / CDN / reverse proxies
  "allowlist": {
    "ips": ["198.51.100.10"],                // your own scanners, pentest vendor
    "user_agent_contains": ["Qualys"],
    "users": ["svc-vulnscan@example.com"],
    "llm_allowed_sources": ["10.20.5.0/24"]  // hosts approved to call AI APIs
  },
  "field_map": {"src": "Client Address"},    // unusual column names
  "thresholds": {"spray_users": 15}          // any detector threshold
}
```

Everything is also available as flags: `--sensitivity`, `--trusted-proxy`, `--map`, `--since 7d` / `--until` (relative like `7d`, `12h`, `yesterday`, or dates). Settings files may contain `//` comments. In the app, open **Hunt settings**.

## Loading the FBI indicators

1. Save the PSA or FLASH from ic3.gov (*Save page as*, or keep the PDF).
2. `spoor iocs import PSA261205.html --name psa-2026-12-05`
3. Review it with `spoor iocs list`, then open the JSON it reports.

In the app, drop the saved alert into **Indicators**. It is used for that hunt only.

## For SIEM teams

`spoor rules -o hunt-pack` writes Sigma rules plus Microsoft Sentinel (KQL) and Splunk (SPL) hunts that mirror the detectors, for continuous coverage.

## Automation

- Exit code **2** means suspicious or likely-agentic activity was found, **0** means nothing at that level, and **1** means a usage or input error.
- `--formats all -o reports/` writes every export in one go.
- `--json results.json` gives you machine-readable results.

## Limitations

- SPOOR sees only the logs you give it, and only for that period. Read *What SPOOR couldn't see* in every report.
- Thresholds are starting points. Very busy APIs or shared NAT egress may need the *quiet* preset or an allowlist.
- User-agent checks are easy to evade; the timing and shape detectors are where the strength is.
- Prompt-injection checks catch hidden and obvious instructions, not every well-written attack. Keep a human approving money and record changes.
- It is a hunting aid, not an incident response service. If you find a likely compromise, preserve evidence and bring in your IR team or the FBI (ic3.gov).

## Responsible use

Run SPOOR only on logs and content you are authorized to analyze. The demo uses documentation-only IP ranges (RFC 5737) and invented names.

## Sources

- FBI FLASH-20261113-001, *Threat Overview of ARTEX Autonomous Penetration Testing Framework* (13 Nov 2026), TLP:CLEAR
- IC3 PSA I-120526-PSA, *Cyber Actors Use Super Intelligence to Automate Attacks Against US Government and Private Sector* (5 Dec 2026): https://www.ic3.gov/PSA/2026/PSA261205

## License

MIT © NEATLABS™ / Security 360, LLC. Contributions welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
