# Quick start

About fifteen minutes from install to a finished hunt.

## 1. Try the demo first

Run it on synthetic logs to see what a finished hunt looks like. Every address and name in the demo is invented.

```bash
spoor demo --open
```

## 2. Gather a few log exports

Most value comes from three sources: sign-ins (Entra ID, Okta or Microsoft 365), web or load balancer logs for anything internet-facing, and egress proxy or DNS logs. Cover at least the last 7 days. The guides below show where to find each one.

```bash
spoor guide
```

## 3. Optional: load the FBI indicators

Save the PSA or FLASH page from ic3.gov and import it. SPOOR pulls out the IP addresses and skips private and example ranges.

```bash
spoor iocs import PSA261205.html
```

## 4. Run the hunt

Drop the files into the app, or point the command line at a folder. Add an allowlist for your own scanners so they don't show up as attackers.

```bash
spoor hunt ./logs --content ./mail-export --open
```

## 5. Read the bottom line, then the storylines

The summary tells you whether anything looks agentic and what to do first. Each storyline walks through one source step by step, with the evidence rows behind it.

## 6. Share safely

Export a share-safe copy for anyone outside your team. Usernames, internal IPs and hostnames become one-way aliases; attacker indicators stay so others can use them.

```bash
spoor hunt ./logs --share-safe --formats pdf,stix
```

Prefer clicking? Run `spoor serve` (or double-click the **SPOOR** desktop shortcut on Windows). The app has the same guide under **Help & quick start**.
