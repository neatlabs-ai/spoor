# FAQ

### Does SPOOR send my logs anywhere?

No. It makes no network connections at all: no telemetry, no update checks, no AI calls. The web app only accepts connections from this computer.

### Does it scan my network?

No. SPOOR reads log files you give it. It never probes devices, ports or the internet, so it is safe to run anywhere you are allowed to read the logs.

### It found nothing. Am I safe?

Not necessarily. Check 'What SPOOR couldn't see' and the Inputs table: missing sign-in, web or egress logs leave big blind spots. A clean result covers only the logs and period you gave it.

### One IP is doing everything in my web logs.

That is usually a load balancer, CDN or reverse proxy. Log X-Forwarded-For (or use the CDN's own logs) and add the proxy to trusted proxies in Settings. SPOOR warns you when it sees this.

### My own vulnerability scanner is flagged.

Expected: scanners behave like attackers. Add its IP or user agent to the allowlist. Its findings stay in the report marked suppressed, so nothing is hidden silently.

### A file shows 0 events.

SPOOR couldn't find a timestamp or recognize the format. Run 'spoor inspect <file>' to see what it found, then map the column names (for example ts = When, src = Client Address) under Settings or with --map.

### Should I block every IP in the report?

No. Indicator lists are historical and cloud addresses get reassigned. Block where several behavior findings agree, prefer temporary blocks, and review them.

### Which sensitivity should I use?

Balanced for most environments. Quiet for very busy sites or shared NAT egress. Thorough when you already suspect an incident and want every lead.

### Bingbot or Googlebot shows up in my results.

Crawlers re-reading old sitemaps look like fuzzing. SPOOR lowers recon findings from sources that identify as known crawlers and monitors, but user agents can be faked: confirm with a reverse-DNS lookup, then allowlist the address if it checks out.

### My office address shows many failed sign-ins.

If most of those people signed in successfully right after, SPOOR treats it as mistyping on a shared network (common after password changes) and marks it low. A real spray mostly fails, and its rare successes are the accounts to investigate.

### Numbered accounts were flagged but HR created them.

Provisioning scripts create accounts like intern01, intern02 in seconds, which is also an ARTEX fingerprint. Confirm who ran it, then add the script's account or host to the allowlist so it is marked suppressed next time.

### Can I just drop a zipped folder?

Yes. SPOOR reads .zip archives of logs or content. It unpacks them to a private temporary folder with size and file-count limits, skips archives inside archives, and deletes everything when the hunt finishes.

### My timestamps are in local time, not UTC.

SPOOR treats times without a time zone as UTC, which is what IIS, Entra, Okta and most cloud exports use. If your export is in local time, the timeline shifts but the detections still work, because they look at the gaps between events.

# Glossary

- **Agentic attack**: An attack run by an AI agent framework (like ARTEX) that plans, retries and adapts on its own at machine speed.
- **Password spray**: Trying a few common passwords against many accounts, slowly, to avoid lockouts.
- **Distributed spray**: A spray spread across many IP addresses (often rotating proxies), each making only a few attempts.
- **Non-human identity**: A service account, app registration, API key or token used by software rather than a person.
- **Prompt injection**: Instructions hidden in content (an email, invoice or ticket) aimed at tricking an AI assistant into taking actions.
- **Defanged**: An indicator written so it can't be clicked or resolved by accident, for example 203.0.113[.]45.
- **TLP**: Traffic Light Protocol: AMBER means share only within your organization and with clients who need it; GREEN means shareable within the community.
- **STIX**: A standard JSON format for sharing threat intelligence between tools and organizations.
