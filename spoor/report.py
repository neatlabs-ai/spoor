"""Builds the report data and renders the self-contained HTML report.

Output safety:
- the page has a strict Content-Security-Policy: no network access at all,
  and only SPOOR's own script/style (pinned by SHA-256 hash) may run
- log data is embedded as inert JSON with <, >, & escaped, and the page
  writes it with textContent only (attacker-controlled strings stay text)
- share-safe mode pseudonymizes users, internal IPs and hostnames
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from importlib import resources
from typing import Optional

from . import __version__
from .model import Event, Finding
from .detectors import source_key
from .privacy import Redactor, scrub_text

DETECTORS = [
    ("UA001", "ARTEX user agent", "'artex' in the user agent, e.g. artex-auth-pentest", "PSA"),
    ("UA002", "Friendly scanner user agent", "'authorized', 'security-scan', 'pentest' used to blend in", "PSA"),
    ("UA003", "Browser automation on logins", "HeadlessChrome / Playwright / scripted clients on login endpoints", "PSA"),
    ("UA004", "User agent switch", "user agent changed after a run of failed requests", "PSA"),
    ("SPD001", "Machine-speed bursts", "request rates no person produces (per second / per minute)", "FLASH + PSA"),
    ("SPD002", "API fan-out", "many different API routes inside 10 seconds", "PSA"),
    ("SPD003", "Sub-second adaptation", "a different request less than a second after each failure", "PSA"),
    ("AUTH001", "Password spraying", "many accounts failing from one source; escalates if a login then succeeds", "FLASH + PSA"),
    ("AUTH002", "Distributed spray", "many IPs, few tries each, many accounts - rotating proxies", "PSA"),
    ("AUTH003", "Scripted login loop", "fetch login page then post in under 2s, repeatedly (CSRF harvesting)", "PSA"),
    ("ENUM001", "Directory fuzzing", "hundreds of distinct paths with mostly error responses", "FLASH"),
    ("ENUM002", "API schema collection", "OpenAPI/Swagger/GraphQL/$metadata and Oracle HCM describe calls", "PSA"),
    ("ENUM003", "Subdomain sweep", "one source hitting many of your hostnames (follows CT-log mining)", "PSA"),
    ("SEQ001", "Sequential naming", "numbered accounts or files created within seconds", "PSA"),
    ("LLM001", "LLM API egress", "hosts calling model APIs or a known reseller", "FLASH"),
    ("LLM002", "Org-wide AI use (context)", "many hosts calling AI APIs at ordinary volumes: summarized once, not scored", "FLASH"),
    ("IOC001", "Indicator match", "source or destination in a loaded indicator set", "FLASH + PSA"),
    ("NHI001", "Non-human identity", "service accounts / client-credential tokens used by a flagged source", "PSA"),
]


def _asset(name: str) -> str:
    return resources.files("spoor.assets").joinpath(name).read_text(encoding="utf-8")


def _sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def safe_json(obj) -> str:
    return (json.dumps(obj, ensure_ascii=False, default=str)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_network(v, strict=False) if "/" in v else ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _chart(events: list[Event], flagged: set[str], buckets: int = 72) -> dict:
    timed = [e for e in events if e.ts]
    if not timed:
        return {"buckets": []}
    t0, t1 = timed[0].ts.timestamp(), timed[-1].ts.timestamp()
    span = max(t1 - t0, 60.0)
    step = span / buckets
    out = [{"flagged": 0, "other": 0} for _ in range(buckets)]
    for e in timed:
        i = min(buckets - 1, int((e.ts.timestamp() - t0) / step))
        out[i]["flagged" if source_key(e.src) in flagged else "other"] += 1
    for i, b in enumerate(out):
        b["start"] = datetime.fromtimestamp(t0 + i * step, tz=timezone.utc).isoformat(timespec="seconds")
        b["end"] = datetime.fromtimestamp(t0 + (i + 1) * step, tz=timezone.utc).isoformat(timespec="seconds")
        b["label"] = b["start"]
    return {"buckets": out, "step_seconds": round(step, 1)}


def build_data(result: dict, events: list[Event], files: list[dict], ioc_sets: list[dict],
               injection: Optional[list] = None, share_safe: bool = False, ctx: Optional[dict] = None) -> dict:
    from . import storyline
    ctx = ctx or {}
    red = Redactor(share_safe)

    def ent(v: str) -> str:
        if not v:
            return v
        if _is_ip(v):
            return red.ip(v)
        if "@" in v:
            return red.user(v)
        return red.text(v)

    def ev(d: dict) -> dict:
        d = dict(d)
        d["src"] = red.ip(d["src"])
        d["via"] = red.ip(d.get("via", ""))
        d["user"] = red.user(d["user"])
        d["host"] = red.host(d["host"]) if share_safe else d["host"]
        d["path"] = red.text(d["path"])
        d["query"] = red.text(d["query"])
        d["target"] = red.text(d["target"])
        d["ua"] = scrub_text(d["ua"])
        return d

    findings = []
    for f in result["findings"]:
        fd = f.to_dict()
        fd["entity"] = ent(fd["entity"])
        fd["related"] = [ent(r) for r in fd.get("related", [])]
        fd["summary"] = red.text(fd["summary"])
        fd["evidence"] = [ev(x) for x in fd["evidence"]]
        findings.append(fd)
    flagged = {e["entity"] for e in result["entities"] if e["score"] >= 40}
    entities = []
    for e in result["entities"]:
        if e["entity"] == "multiple sources":
            continue  # the AUTH002 finding itself; its members are listed individually
        x = dict(e)
        x["cluster"] = "spray" if e["detectors"] == ["AUTH002"] else ""
        x["entity"] = ent(e["entity"])
        x["user_agents"] = [scrub_text(u) for u in e["user_agents"]]
        x["first_seen"] = e["first_seen"].isoformat() if e["first_seen"] else None
        x["last_seen"] = e["last_seen"].isoformat() if e["last_seen"] else None
        entities.append(x)
    inj = None
    if injection is not None:
        inj = []
        for d in injection:
            dd = d.to_dict()
            for h in dd["hits"]:
                h["excerpt"] = red.text(h["excerpt"])
            inj.append(dd)
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
        inj.sort(key=lambda d: order.get(d["severity"], 5))
    timed = [e.ts for e in events if e.ts]
    return {
        "meta": {
            "version": __version__,
            "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "mode": "share" if share_safe else "full",
            "files": files,
            "event_count": result["event_count"],
            "sources": result["sources"],
            "range": [min(timed).isoformat() if timed else None, max(timed).isoformat() if timed else None],
            "ioc_sets": ioc_sets,
            "settings": ctx.get("settings", {}),
            "window": ctx.get("window", [None, None]),
        },
        "story": storyline.build(result, files, injection, red, ctx.get("resolve", {})),
        "entities": entities,
        "findings": findings,
        "chart": _chart(events, flagged),
        "injection": inj,
        "detectors": [{"id": a, "name": b, "desc": c, "ref": d} for a, b, c, d in DETECTORS],
        "export_formats": _export_formats(),
    }


def _export_formats() -> list[dict]:
    from .exports import FORMATS, ORDER, available
    ok = available()
    return [{"id": k, "label": FORMATS[k][0], "desc": FORMATS[k][3]} for k in ORDER if ok.get(k)]


def render_html(data: dict) -> tuple[str, str]:
    """Returns (html, csp). The CSP is also embedded as a meta tag."""
    style = _asset("report.css")
    script = _asset("report.js")
    csp = (f"default-src 'none'; script-src {_sha(script)}; style-src {_sha(style)}; "
           "img-src data:; base-uri 'none'; form-action 'none'")
    page = _asset("report.html")
    # Fill the data slot last, so text inside the logs can never be mistaken
    # for one of the other placeholders.
    page = (page.replace("__CSP__", csp).replace("__STYLE__", style)
                .replace("__SCRIPT__", script).replace("__DATA__", safe_json(data)))
    return page, csp
