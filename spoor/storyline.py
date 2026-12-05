"""Plain-English layer over the findings: bottom line, attack storylines,
score explanations, prioritized actions and coverage gaps.

Everything here is derived from findings and file diagnostics only - no
guesses, no outside lookups - so every sentence can be traced to evidence.
"""
from __future__ import annotations

import re
from collections import defaultdict

from .detectors import points
from .model import Finding

STAGE = {
    "ENUM003": ("Reconnaissance", 1), "ENUM001": ("Reconnaissance", 1), "ENUM002": ("Reconnaissance", 1),
    "SPD001": ("Reconnaissance", 1), "SPD002": ("Reconnaissance", 1),
    "UA001": ("Tooling", 0), "UA002": ("Evasion", 2), "UA004": ("Evasion", 2), "UA003": ("Credential access", 3),
    "SPD003": ("Probing", 2), "AUTH001": ("Credential access", 3), "AUTH002": ("Credential access", 3),
    "AUTH003": ("Credential access", 3), "NHI001": ("Persistence & privilege", 5),
    "SEQ001": ("Persistence & privilege", 5), "LLM001": ("Command & control", 6), "IOC001": ("Known infrastructure", 0),
}
STAGE_ORDER = ["Tooling", "Known infrastructure", "Reconnaissance", "Probing", "Evasion", "Credential access",
               "Initial access", "Persistence & privilege", "Command & control"]


def _first_sentence(text: str) -> str:
    # split only where a sentence really ends (". " followed by a capital), so "e.g." survives
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9])", text.strip(), maxsplit=1)
    out = parts[0]
    return out if len(out) <= 280 else out[:277].rstrip() + "..."


def _stage(f: Finding) -> str:
    if f.detector == "AUTH001" and f.severity == "critical":
        return "Initial access"
    if f.detector == "SEQ001" and "files" in f.title:
        return "Staging"
    return STAGE.get(f.detector, ("Other", 9))[0]


def score_breakdown(fs: list[Finding]) -> dict:
    live = {id(f): f for f in fs if not f.suppressed}.values()
    rows = [{"detector": f.detector, "title": f.title, "severity": f.severity, "points": points(f)}
            for f in sorted(live, key=lambda x: -points(x))]
    dets = {r["detector"] for r in rows}
    bonus = 15 if len(dets) >= 3 else 0
    raw = sum(r["points"] for r in rows) + bonus
    capped_ioc = dets == {"IOC001"}
    return {"rows": rows, "bonus": bonus, "raw": raw, "capped": raw > 100 or capped_ioc,
            "ioc_only": capped_ioc,
            "suppressed": sorted({f.detector for f in fs if f.suppressed})}


def build(result: dict, files: list[dict], injection, red, resolve_info: dict) -> dict:
    by_ent: dict[str, list[Finding]] = defaultdict(list)
    for f in result["findings"]:
        by_ent[f.entity].append(f)
        for r in f.related:
            if r != f.entity:
                by_ent[r].append(f)
    ents = result["entities"]

    # ------------------------------------------------ storylines for top sources
    stories = []
    for e in [x for x in ents if x["score"] >= 40][:5]:
        fs = sorted({id(f): f for f in by_ent[e["entity"]] if not f.suppressed}.values(),
                    key=lambda f: (f.first_seen or e["first_seen"], STAGE_ORDER.index(_stage(f)) if _stage(f) in STAGE_ORDER else 99))
        steps = []
        for f in fs:
            steps.append({"time": f.first_seen.isoformat() if f.first_seen else None, "stage": _stage(f),
                          "title": f.title, "detail": red.text(_first_sentence(f.summary)),
                          "severity": f.severity, "detector": f.detector})
        stages = []
        for st in STAGE_ORDER + ["Staging", "Other"]:
            if any(s["stage"] == st for s in steps):
                stages.append(st)
        span = ""
        if e["first_seen"] and e["last_seen"]:
            mins = (e["last_seen"] - e["first_seen"]).total_seconds() / 60
            span = f"{mins:.0f} minutes" if mins >= 1 else "under a minute"
        stories.append({
            "entity": _red_ent(red, e["entity"]), "score": e["score"], "verdict": e["verdict"], "stages": stages,
            "span": span, "steps": steps, "why": score_breakdown(by_ent[e["entity"]]),
            "headline": _headline(e, stages, fs),
        })

    # ------------------------------------------------ bottom line + actions
    live = [f for f in result["findings"] if not f.suppressed]
    dets = defaultdict(list)
    for f in live:
        dets[f.detector].append(f)
    likely = [x for x in ents if x["score"] >= 70]
    susp = [x for x in ents if 40 <= x["score"] < 70]
    bullets, actions = [], []
    if not result["event_count"]:
        bullets.append("No log events were analyzed" + (", so this was a content-only scan." if injection is not None
                                                          else ". Check the Inputs table: the files may be empty or in a format SPOOR didn't recognize."))
    elif likely:
        bullets.append(f"{len(likely)} source{'s' if len(likely) > 1 else ''} show{'' if len(likely) > 1 else 's'} several independent signs of an automated, agent-driven attack.")
    elif susp:
        bullets.append(f"{len(susp)} source{'s' if len(susp) > 1 else ''} show{'' if len(susp) > 1 else 's'} suspicious automation, but not the full pattern of an agentic attack.")
    else:
        bullets.append("No source showed the pattern of an agentic attack in these logs.")
    wins = [f for f in dets.get("AUTH001", []) if f.severity == "critical"]
    if wins:
        accts = sorted({ev["user"] for f in wins for ev in f.evidence if ev.get("outcome") == "success" and ev.get("user")})
        bullets.append("A password spray was followed by successful sign-in" + (f" ({len(accts)} account{'s' if len(accts) != 1 else ''})" if accts else "") + ". Treat those accounts as compromised.")
        actions.append(("now", "Contain the accounts that signed in after the spray",
                        "Reset passwords, revoke sessions and refresh tokens, and review MFA methods added after the first success."))
    if dets.get("AUTH002"):
        n = len(dets["AUTH002"][0].related)
        bullets.append(f"A low-and-slow spray came from {n} rotating IP addresses, which per-IP lockouts won't stop.")
        actions.append(("soon", "Add per-account and per-tenant sign-in limits",
                        "Smart lockout and risk-based sign-in policies catch sprays that rotate IPs."))
    if dets.get("NHI001"):
        bullets.append("A flagged source used service accounts or client-credential tokens (non-human identities).")
        actions.append(("now", "Rotate the service credentials that source touched",
                        "Preserve sign-in logs first. Remove added secrets or certificates instead of deleting the app registration."))
    if dets.get("SEQ001"):
        if likely or susp:
            bullets.append("Numbered accounts or files were created within seconds, a fingerprint the PSA attributes to ARTEX.")
        else:
            bullets.append("Numbered accounts or files were created within seconds. The PSA lists this as an ARTEX "
                           "fingerprint, but with nothing else suspicious it is most often a provisioning script: "
                           "confirm who ran it, then allowlist it.")
        if likely or susp:
            actions.append(("now", "Review and disable the bulk-created accounts",
                            "Check who created them and what roles or group memberships they received."))
        else:
            actions.append(("soon", "Confirm who created the numbered accounts or files",
                            "If it was your own provisioning or onboarding script, allowlist its account. "
                            "If nobody can explain it, disable them and check their roles."))
    llm = dets.get("LLM001", [])
    if llm:
        hosts = ", ".join(_red_ent(red, f.entity) for f in llm[:3])
        bullets.append(f"Internal host{'s' if len(llm) > 1 else ''} {hosts} called LLM APIs" + (" through a known reseller" if any(f.severity == "high" for f in llm) else "") + ".")
        actions.append(("now", "Check the hosts calling AI APIs",
                        "Find the process making the calls. An agent framework on a compromised server needs a model to talk to."))
    if dets.get("ENUM002"):
        actions.append(("soon", "Stop handing out your API map",
                        "Require authentication for OpenAPI/Swagger, GraphQL introspection, $metadata and Oracle HCM describe endpoints."))
    if resolve_info.get("warnings"):
        bullets.append("Results are limited: a load balancer or proxy appears to hide the real visitors in the web "
                       "logs. See the warning under 'What SPOOR couldn't see'.")
    flagged_docs = [d for d in (injection or []) if d.hits]
    if flagged_docs:
        bullets.append(f"{len(flagged_docs)} item{'s' if len(flagged_docs) != 1 else ''} your AI tools might read contain hidden or injected instructions.")
        actions.append(("now", "Quarantine the poisoned content",
                        "Remove it from mailboxes or queues that AI assistants process, and require a human to approve payments or record changes."))
    if likely or susp:
        actions.insert(0, ("now", "Preserve evidence before changing anything",
                           "Export sign-in, audit and web logs for the period in this report. The FBI asks that evidence be kept before irreversible changes."))
        actions.append(("soon", "Report it", "File at ic3.gov or contact your FBI field office. The share-safe report is fine to send."))
    if dets.get("IOC001"):
        actions.append(("soon", "Corroborate indicator matches before blocking",
                        "Cloud and proxy IPs get reassigned. Block where behavior findings agree, and review temporary blocks."))
    seen, uniq = set(), []
    for a in actions:
        if a[1] not in seen:
            seen.add(a[1])
            uniq.append({"when": a[0], "title": a[1], "detail": a[2]})

    # ------------------------------------------------ coverage / blind spots
    kinds = defaultdict(int)
    for f in files:
        for k, n in (f.get("kinds") or {}).items():
            kinds[k] += n
    gaps = []
    if not kinds.get("signin"):
        gaps.append(("Sign-in logs", "Without Entra ID, Okta or Microsoft 365 sign-ins, sprays against your identity provider and successful logins after a spray are invisible."))
    if not kinds.get("http"):
        gaps.append(("Web / API logs", "Without web, IIS, ADFS or load balancer logs, scanning, fuzzing, schema harvesting and machine-speed bursts are invisible."))
    if not kinds.get("proxy"):
        gaps.append(("Egress proxy or DNS logs", "Without them SPOOR can't see internal hosts calling LLM APIs, the strongest sign of an agent running inside."))
    if not kinds.get("audit"):
        gaps.append(("Directory audit logs", "Without them, bulk-created accounts and changes to service principals are invisible."))
    if injection is None:
        gaps.append(("Content for prompt injection", "No emails, tickets or documents were scanned for hidden instructions aimed at your AI tools."))
    return {
        "bottom_line": bullets,
        "actions": uniq[:8],
        "stories": stories,
        "coverage": {"present": {k: v for k, v in kinds.items()}, "gaps": [{"title": t, "detail": d} for t, d in gaps]},
        "proxy": {"rewritten": resolve_info.get("rewritten", 0),
                  "proxies": [{**p, "ip": red.ip(p["ip"])} for p in resolve_info.get("proxies", [])],
                  "warnings": [red.text(w) for w in resolve_info.get("warnings", [])]},
    }


def _red_ent(red, v: str) -> str:
    if "@" in v:
        return red.user(v)
    return red.ip(v) if v.replace(".", "").replace(":", "").isalnum() else red.text(v)


def _headline(e: dict, stages: list[str], fs: list[Finding]) -> str:
    chain = " → ".join(s for s in stages if s not in ("Known infrastructure", "Tooling"))
    tool = " Identified itself as ARTEX." if any(f.detector == "UA001" for f in fs) else ""
    return (f"{e['verdict']} ({e['score']}/100). Moved through {chain.lower() or 'one stage'}"
            f"{' in ' + _span(e) if _span(e) else ''}.{tool}")


def _span(e: dict) -> str:
    if not (e.get("first_seen") and e.get("last_seen")):
        return ""
    mins = (e["last_seen"] - e["first_seen"]).total_seconds() / 60
    if mins < 1:
        return "under a minute"
    if mins < 120:
        return f"{mins:.0f} minutes"
    return f"{mins / 60:.1f} hours"
