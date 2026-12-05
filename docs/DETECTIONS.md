# Detections

Every detector maps to behavior described in **FBI FLASH-20261113-001** (FLASH, 13 Nov 2026) and **IC3 PSA I-120526-PSA** (PSA, 5 Dec 2026).
Thresholds below are the *balanced* preset; *quiet* multiplies count thresholds by 1.6 and *thorough* by 0.6.

| ID | Behavior | Looks for | Stage | Source |
|---|---|---|---|---|
| UA001 | ARTEX user agent | 'artex' in the user agent, e.g. artex-auth-pentest | Tooling | PSA |
| UA002 | Friendly scanner user agent | 'authorized', 'security-scan', 'pentest' used to blend in | Evasion | PSA |
| UA003 | Browser automation on logins | HeadlessChrome / Playwright / scripted clients on login endpoints | Credential access | PSA |
| UA004 | User agent switch | user agent changed after a run of failed requests | Evasion | PSA |
| SPD001 | Machine-speed bursts | request rates no person produces (per second / per minute) | Reconnaissance | FLASH + PSA |
| SPD002 | API fan-out | many different API routes inside 10 seconds | Reconnaissance | PSA |
| SPD003 | Sub-second adaptation | a different request less than a second after each failure | Probing | PSA |
| AUTH001 | Password spraying | many accounts failing from one source; escalates if a login then succeeds | Credential access | FLASH + PSA |
| AUTH002 | Distributed spray | many IPs, few tries each, many accounts - rotating proxies | Credential access | PSA |
| AUTH003 | Scripted login loop | fetch login page then post in under 2s, repeatedly (CSRF harvesting) | Credential access | PSA |
| ENUM001 | Directory fuzzing | hundreds of distinct paths with mostly error responses | Reconnaissance | FLASH |
| ENUM002 | API schema collection | OpenAPI/Swagger/GraphQL/$metadata and Oracle HCM describe calls | Reconnaissance | PSA |
| ENUM003 | Subdomain sweep | one source hitting many of your hostnames (follows CT-log mining) | Reconnaissance | PSA |
| SEQ001 | Sequential naming | numbered accounts or files created within seconds | Persistence & privilege | PSA |
| LLM001 | LLM API egress | hosts calling model APIs or a known reseller | Command & control | FLASH |
| LLM002 | Org-wide AI use (context) | many hosts calling AI APIs at ordinary volumes: summarized once, not scored | - | FLASH |
| IOC001 | Indicator match | source or destination in a loaded indicator set | Known infrastructure | FLASH + PSA |
| NHI001 | Non-human identity | service accounts / client-credential tokens used by a flagged source | Persistence & privilege | PSA |

## Scoring

| Severity | Points |
|---|---|
| critical | 45 |
| high | 25 |
| medium | 12 |
| low | 4 |

- Three or more *different* detectors on one source add **+15**: independent behaviors agreeing is what separates an agent from a noisy client.
- A source flagged **only** by an indicator match is capped at **30**. Indicator lists are historical and cloud IPs get reassigned.
- Scores cap at 100. Verdicts: **70+** likely agentic attack, **40-69** suspicious automation, **15-39** worth a look.
- Allowlisted findings score nothing but stay visible as *suppressed*.

## Default thresholds (balanced)

| Setting | Value |
|---|---|
| `burst_per_sec` | 15 |
| `burst_per_min` | 300 |
| `api_fanout_distinct` | 8 |
| `fast_retry_seconds` | 1.0 |
| `fast_retry_min` | 10 |
| `spray_users` | 10 |
| `dist_spray_sources` | 10 |
| `dist_spray_max_per_src` | 3 |
| `fuzz_distinct_paths` | 200 |
| `fuzz_404_ratio` | 0.6 |
| `subdomain_hosts` | 15 |
| `seq_run` | 4 |
| `seq_window_s` | 60 |
| `login_loop_cycles` | 10 |
| `ua_switch_failures` | 20 |

Override any of them in `spoor-settings.json` under `thresholds`.

## Prompt-injection checks

| ID | Looks for |
|---|---|
| INJ001 | Instruction-override language ("ignore previous instructions", "do not tell the user", chat-template tokens) |
| INJ002 | Text hidden from people in HTML: display:none, white-on-white, zero-size fonts, off-screen text, HTML comments |
| INJ003 | Invisible Unicode: zero-width characters, bidirectional controls, Unicode tag characters (decoded and shown) |
| INJ004 | Base64 blobs that decode to instructions |
| INJ005 | Any of the above aimed at money, credentials or permissions raises severity |

## Built-in noise handling

- **Shared office or VPN addresses:** when most accounts that failed a sign-in succeed moments later from the same address (people mistyping after a password change), AUTH001 is lowered to *low* and says so.
- **MFA and consent prompts:** Entra "interrupted" results (50074, 50076 and similar) are not counted as failures.
- **App retries and token refresh:** SPD003 needs the follow-up requests to vary. A client retrying, or refreshing a token, goes to the same place each time; an agent explores.
- **Search crawlers and uptime monitors:** recon-shaped findings from sources that identify as Googlebot, Bingbot, UptimeRobot and similar are lowered, with a reminder that user agents can be faked and should be checked with reverse DNS.
- **Organization-wide AI use:** when ten or more internal hosts call AI APIs at ordinary volumes, they become one unscored context line (LLM002). Resellers and heavy outliers are still listed one by one.
- **Load balancers:** see the README. Requests are attributed to their real clients when forwarded-for headers exist, with a warning when they don't.

## Known limits

- User-agent checks are easy to evade once attackers read the PSA. The timing and shape detectors (SPD003, AUTH002, ENUM002, SEQ001) are much harder to dodge.
- Prompt-injection checks catch hidden and obvious instructions. A well-written injection in plain business language can pass. Pair SPOOR with a human approval step for money and record changes.
- SPOOR only sees the logs you give it. See *What SPOOR couldn't see* in every report.
