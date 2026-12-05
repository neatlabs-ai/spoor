# Where to find each log

You don't need all of them. Sign-ins + web/load balancer + egress proxy/DNS covers most of what the FBI describes.
Not sure how SPOOR will read a file? Run `spoor inspect <file>`.

## Microsoft Entra ID sign-ins

*Why:* Shows sprays against Microsoft 365 / Azure and, most importantly, a successful sign-in after a spray.

1. Open entra.microsoft.com and go to Identity, then Monitoring & health, then Sign-in logs.
2. Set the date range (last 7 to 30 days).
3. Choose Download, then JSON (preferred) or CSV.
4. Repeat on the 'Service principal sign-ins' tab to catch non-human identity abuse.

> How far back you can go depends on your license. Export soon after an incident.

## Microsoft 365 Unified Audit Log

*Why:* Sign-in successes and failures plus account and mailbox changes, in one export.

1. Open the Microsoft Purview portal and go to Audit.
2. Search the date range (optionally filter to UserLoggedIn, UserLoginFailed and 'Add user').
3. Export the results to CSV. SPOOR reads the AuditData column automatically.

> Auditing must already be on for the period you want.

## Okta System Log

*Why:* Sign-in attempts and outcomes for Okta-protected apps.

1. In the Okta Admin Console go to Reports, then System Log.
2. Set the time range and choose Download CSV (or use the System Log API for JSON).

## IIS, Exchange (EWS / OWA / Autodiscover)

*Why:* Login testing against Exchange and anything else hosted on IIS.

1. On each Exchange or IIS server, open C:\inetpub\logs\LogFiles\W3SVC1 (Default Web Site; other sites use other W3SVC numbers).
2. Copy the u_ex*.log files for the period you want. Add them as-is; SPOOR reads the #Fields header.

> If the server sits behind a load balancer, enable the X-Forwarded-For custom field in IIS logging so SPOOR can see real client addresses.

## AD FS

*Why:* The PSA calls out ADFS probing and spraying.

1. AD FS does not write IIS-style web logs by default. The best source is the device in front of it: Web Application Proxy, load balancer, WAF or reverse proxy access logs.
2. Also useful: failed-authentication events (AD FS 411 and 1203) exported from your SIEM as CSV with time, IP address, user and result columns.

> Any CSV with a time, a source IP and a user works. Map unusual column names under Settings.

## Apache / Nginx

*Why:* Scanning, fuzzing, API schema harvesting and machine-speed bursts against your websites and APIs.

1. Linux defaults: /var/log/apache2/access.log* or /var/log/httpd/access_log*, and /var/log/nginx/access.log*.
2. Copy the files for the period you want, including rotated .gz files.

> Behind a CDN or load balancer, log $http_x_forwarded_for (nginx's default 'main' format does) so SPOOR can find the real client.

## Cloudflare, AWS ALB, Azure Front Door / Application Gateway

*Why:* When a CDN or load balancer fronts your sites, its logs show the real visitor addresses.

1. Cloudflare: export the HTTP requests dataset as JSON (Logpush or Log Explorer, depending on your plan).
2. AWS ALB: enable access logs on the load balancer; download the .log.gz files from the S3 bucket.
3. Azure Front Door / Application Gateway: Diagnostic settings, send access logs to a storage account, download the JSON.

## Egress proxy, firewall or DNS

*Why:* The strongest sign of an agent running inside: a server talking to an LLM API it has no reason to use.

1. Export from your proxy, firewall or DNS server (or SIEM) as CSV or JSON.
2. Columns needed: time, internal source IP, destination host or domain.

> Allowlist subnets that are approved to use AI services (llm_allowed_sources).

## Directory audit (accounts created)

*Why:* ARTEX creates numbered accounts and files within seconds.

1. Entra: Identity, then Monitoring & health, then Audit logs. Download JSON or CSV.
2. On-prem Active Directory: export Windows event 4720 (user account created) from your SIEM as CSV with time, target account and actor.

## Content for prompt injection

*Why:* Hidden instructions in emails, invoices or tickets that your AI assistants read.

1. Emails: save messages as .eml (Outlook on the web: drag a message to the desktop; Outlook desktop .msg files aren't supported, so forward them as attachments from Outlook on the web or use another client).
2. Invoices and documents: .pdf and .docx are read as text. Word text formatted as hidden, white or tiny is flagged on its own.
3. Tickets: export from your helpdesk as CSV or JSON.
4. Many files? Zip them and drop the .zip.

> SPOOR never opens attachments or renders HTML. It reads text only.

## Anything else

Any CSV (comma, semicolon, tab or pipe; UTF-8 or UTF-16), JSON or JSON-lines file with a timestamp and a source IP works, and so does a .zip of them. If the column names are unusual, map them:

```bash
spoor inspect export.csv
spoor hunt export.csv --map "ts=When" --map "src=Client Address" --map "user=Who"
```

Fields you can map: `ts`, `src`, `method`, `path`, `query`, `status`, `ua`, `user`, `host`, `dest`, `outcome`, `target`, `operation`, `app`, `xff`
