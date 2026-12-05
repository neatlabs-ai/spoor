"""Report exports. Every format is rendered from the same report data dict,
which is already redacted for the chosen mode, so share-safe carries through
to every format automatically.

Output safety, per format:
- PDF: all text is XML-escaped before reportlab's mini-markup sees it
- Excel: strings that start like a formula are stored as text, never formulas;
  illegal control characters are stripped
- Word: control characters stripped (they would corrupt the XML)
- CSV: formula-injection guard on every cell
- STIX: only external indicators from high-scoring sources; aliases are never exported
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone

from .. import __version__

FORMATS = {
    "html": ("Interactive report", "text/html", "html", "The full interactive report. Opens in any browser, works offline."),
    "pdf": ("PDF report", "application/pdf", "pdf", "Executive-ready printable report with storyline, findings and evidence."),
    "docx": ("Word report", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx",
             "Editable report for adding your own notes before it goes to leadership or a client."),
    "xlsx": ("Excel workbook", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx",
             "Sources, findings, evidence and inputs on separate sheets, filterable."),
    "md": ("Markdown", "text/markdown", "md", "For tickets, wikis and GitHub issues."),
    "stix": ("STIX 2.1 bundle", "application/json", "stix.json",
             "Indicators and sightings for threat-intel platforms (MISP, OpenCTI, Sentinel TI)."),
    "csv": ("Findings CSV", "text/csv", "csv", "One row per finding, for any spreadsheet or SIEM import."),
    "json": ("Full JSON", "application/json", "json", "Everything in the report, machine-readable."),
    "blocklist": ("Review list (IPs)", "text/plain", "ips.txt",
                  "External IPs scored 70+, one per line with comments. Review before blocking anything."),
}
ORDER = ["html", "pdf", "docx", "xlsx", "md", "stix", "csv", "json", "blocklist"]

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def clean(v) -> str:
    return _CTRL.sub("", "" if v is None else str(v))


def ts(v, short=False) -> str:
    if not v:
        return "-"
    s = str(v).replace("T", " ").replace("+00:00", "Z")
    s = re.sub(r"\.\d+", "", s)
    return s[11:19] if short else s


def filename(data: dict, fmt: str) -> str:
    stamp = (data["meta"].get("generated") or "")[:16].replace(":", "").replace("T", "-")
    mode = "share-safe" if data["meta"]["mode"] == "share" else "full"
    return f"spoor-report-{stamp}-{mode}.{FORMATS[fmt][2]}"


def tlp(data: dict) -> str:
    return "TLP:GREEN" if data["meta"]["mode"] == "share" else "TLP:AMBER"


def kpis(data: dict) -> list[tuple[str, str]]:
    ents = data["entities"]
    live = [f for f in data["findings"] if not f["suppressed"]]
    inj = data.get("injection")
    return [
        (f"{data['meta']['event_count']:,}", "events analyzed"),
        (f"{data['meta']['sources']:,}", "sources seen"),
        (str(sum(1 for e in ents if e["score"] >= 70)), "likely agentic"),
        (str(sum(1 for f in live if f["severity"] in ("critical", "high"))), "critical + high findings"),
        (str(sum(1 for d in inj if d["severity"] != "none")) if inj is not None else "-", "content items flagged"),
    ]


def grouped_entities(data: dict, limit: int = 40) -> list[dict]:
    """Sources for tables, with members of a distributed spray collapsed into one row."""
    solo = [e for e in data["entities"] if not e.get("cluster")]
    members = [e for e in data["entities"] if e.get("cluster") == "spray"]
    rows = list(solo)
    if members:
        rows.append({"entity": f"{len(members)} IPs - distributed spray cluster", "score": max(m["score"] for m in members),
                     "verdict": "Spray cluster (each IP tried only a few logins)", "detectors": ["AUTH002"],
                     "suppressed": [], "events": sum(m["events"] for m in members),
                     "users": sum(m["users"] for m in members), "cluster": "group",
                     "members": [m["entity"] for m in members]})
    rows.sort(key=lambda e: -e["score"])
    return rows[:limit]


def request_text(ev: dict) -> str:
    k = ev.get("kind")
    if k == "http":
        q = ("?" + ev["query"]) if ev.get("query") else ""
        return f"{ev.get('method', '')} {ev.get('host', '')}{ev.get('path', '')}{q}".strip()
    if k == "signin":
        return "sign-in" + (f" - {ev['app']}" if ev.get("app") else "")
    if k == "proxy":
        return f"-> {ev.get('dest', '')}"
    return f"{ev.get('operation') or 'audit'} {ev.get('target', '')}".strip()


def result_text(ev: dict) -> str:
    return str(ev["status"]) if ev.get("status") else (ev.get("outcome") or "")


# -------------------------------------------------------------------- simple formats
def to_json(data: dict) -> bytes:
    return json.dumps(data, indent=2, default=str).encode("utf-8")


def to_csv(data: dict) -> bytes:
    from ..privacy import csv_safe
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    head = ["severity", "detector", "title", "entity", "confidence", "count", "first_seen", "last_seen",
            "suppressed", "attack", "source", "summary"]
    w.writerow(head)
    for f in data["findings"]:
        w.writerow([csv_safe(clean(x)) for x in (f["severity"], f["detector"], f["title"], f["entity"],
                    f["confidence"], f["count"], f["first_seen"], f["last_seen"], f["suppressed"],
                    " ".join(f["attack"]), f["ref"], f["summary"])])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")  # BOM so Excel reads UTF-8


def to_blocklist(data: dict) -> bytes:
    import ipaddress
    from ..privacy import is_internal_ip
    lines = [
        f"# SPOOR {__version__} review list - generated {ts(data['meta']['generated'])}",
        "# External source IPs that scored 70+ (likely agentic attack) and were not flagged on an indicator alone.",
        "# REVIEW BEFORE BLOCKING: cloud and proxy addresses get reassigned, and shared egress can hide",
        "# legitimate users. Prefer temporary blocks you revisit. Format: one IP per line, comment after #.",
        "",
    ]
    n = 0
    for e in data["entities"]:
        if e["score"] < 70 or e["detectors"] == ["IOC001"]:
            continue
        try:
            ipaddress.ip_network(e["entity"], strict=False)
        except ValueError:
            continue
        if is_internal_ip(e["entity"]):
            continue
        lines.append(f"{e['entity']}  # score {e['score']} - {', '.join(e['detectors'])}")
        n += 1
    if not n:
        lines.append("# (no external source met the bar)")
    return ("\n".join(lines) + "\n").encode("utf-8")


def to_markdown(data: dict) -> bytes:
    m = data["meta"]
    st = data["story"]
    esc = lambda s: clean(s).replace("|", "\\|").replace("\n", " ")  # noqa: E731
    out = [f"# SPOOR hunt report", "",
           f"**{tlp(data)}** · {'Share-safe (redacted)' if m['mode'] == 'share' else 'Full detail - contains internal log data'} · "
           f"generated {ts(m['generated'])} · SPOOR {m['version']}", "",
           f"Data window: {ts(m['range'][0])} to {ts(m['range'][1])} · {m['event_count']:,} events · {len(m['files'])} files", "",
           "## Bottom line", ""]
    out += [f"- {esc(b)}" for b in st["bottom_line"]] + [""]
    out += ["| " + " | ".join(l for _, l in kpis(data)) + " |", "|" + "---|" * 5,
            "| " + " | ".join(v for v, _ in kpis(data)) + " |", ""]
    if st["actions"]:
        out += ["## Priority actions", ""]
        out += [f"{i}. **{esc(a['title'])}** ({a['when']}) - {esc(a['detail'])}" for i, a in enumerate(st["actions"], 1)] + [""]
    for s in st["stories"]:
        out += [f"## Storyline: `{esc(s['entity'])}` - {s['score']}/100", "", f"_{esc(s['headline'])}_", "",
                "| Time (UTC) | Stage | What happened |", "|---|---|---|"]
        out += [f"| {ts(x['time'])} | {x['stage']} | **{esc(x['title'])}** - {esc(x['detail'])} |" for x in s["steps"]] + [""]
    out += ["## Sources ranked", "", "| Score | Source | Verdict | Detectors | Events |", "|---|---|---|---|---|"]
    out += [f"| {e['score']} | `{esc(e['entity'])}` | {e['verdict']} | {' '.join(e['detectors'])} | {e['events']:,} |"
            for e in grouped_entities(data, 40)] + [""]
    out += ["## Findings", ""]
    for f in data["findings"]:
        sup = " _(suppressed by allowlist)_" if f["suppressed"] else ""
        out += [f"### [{f['severity'].upper()}] {esc(f['title'])} - `{esc(f['entity'])}`{sup}", "",
                esc(f["summary"]), "",
                f"`{f['detector']}` · confidence {f['confidence']} · ATT&CK {', '.join(f['attack']) or '-'} · source: {f['ref']} · "
                f"{ts(f['first_seen'])} -> {ts(f['last_seen'], True)}", ""]
        if f["evidence"]:
            out += ["| Time | Source | Request | Result | User |", "|---|---|---|---|---|"]
            out += [f"| {ts(ev['ts'])} | `{esc(ev['src'])}` | `{esc(request_text(ev))[:140]}` | {result_text(ev)} | {esc(ev.get('user', ''))} |"
                    for ev in f["evidence"]] + [""]
    if data.get("injection") is not None:
        out += ["## Prompt injection", ""]
        flagged = [d for d in data["injection"] if d["hits"]]
        if not flagged:
            out += ["No hidden instructions found in the content scanned.", ""]
        for d in flagged:
            out += [f"### [{d['severity'].upper()}] `{esc(d['name'])}`", ""]
            out += [f"- **{h['check']} {esc(h['title'])}** - `{esc(h['excerpt'])[:220]}`" for h in d["hits"]] + [""]
    if st["coverage"]["gaps"]:
        out += ["## What SPOOR couldn't see", ""] + [f"- **{g['title']}** - {g['detail']}" for g in st["coverage"]["gaps"]] + [""]
    out += ["## Inputs", "", "| File | Read as | Events | Notes |", "|---|---|---|---|"]
    out += [f"| `{esc(f['name'])}` | {esc(f.get('format_label', f['format']))} | {f['events']:,} | {esc('; '.join(f.get('warnings') or []))} |"
            for f in m["files"]] + [""]
    out += ["---", "", "Generated locally by SPOOR. Behaviors from FBI FLASH-20261113-001 and IC3 PSA I-120526-PSA. "
            "SPOOR detects; it does not block, scan or contact anything."]
    return ("\n".join(out) + "\n").encode("utf-8")


def to_stix(data: dict) -> bytes:
    import ipaddress
    import uuid
    from ..privacy import is_internal_ip
    tlp_ids = {"TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
               "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"}
    marking = tlp_ids[tlp(data)]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ident = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'spoor-tool')}",
             "created": now, "modified": now, "name": "SPOOR (local hunt)", "identity_class": "system"}
    objs, refs = [ident], []
    for e in data["entities"]:
        if e["score"] < 40:
            continue
        try:
            ip = ipaddress.ip_network(e["entity"], strict=False)
        except ValueError:
            continue
        if is_internal_ip(e["entity"]):
            continue
        kind = "ipv6-addr" if ip.version == 6 else "ipv4-addr"
        ind_id = f"indicator--{uuid.uuid4()}"
        first = e.get("first_seen") or now
        objs.append({
            "type": "indicator", "spec_version": "2.1", "id": ind_id, "created": now, "modified": now,
            "created_by_ref": ident["id"], "name": f"{e['verdict']}: {e['entity']}",
            "description": f"SPOOR score {e['score']}/100. Behaviors: {', '.join(e['detectors'])}. "
                           "Cloud and proxy IPs get reassigned; corroborate before blocking.",
            "indicator_types": ["malicious-activity" if e["score"] >= 70 else "anomalous-activity"],
            "pattern": f"[{kind}:value = '{e['entity']}']", "pattern_type": "stix", "valid_from": _stix_ts(first),
            "confidence": min(95, e["score"]), "labels": ["agentic-attack", "artex-style"] + e["detectors"],
            "object_marking_refs": [marking],
        })
        objs.append({
            "type": "sighting", "spec_version": "2.1", "id": f"sighting--{uuid.uuid4()}", "created": now, "modified": now,
            "created_by_ref": ident["id"], "sighting_of_ref": ind_id, "count": max(1, e["events"]),
            "first_seen": _stix_ts(first), "last_seen": _stix_ts(e.get("last_seen") or first),
            "object_marking_refs": [marking],
        })
        refs.append(ind_id)
    objs.append({"type": "report", "spec_version": "2.1", "id": f"report--{uuid.uuid4()}", "created": now, "modified": now,
                 "created_by_ref": ident["id"], "name": "SPOOR agentic attack hunt",
                 "description": " ".join(data["story"]["bottom_line"]), "published": now,
                 "report_types": ["threat-report"], "object_refs": refs or [ident["id"]], "object_marking_refs": [marking]})
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}
    return json.dumps(bundle, indent=2).encode("utf-8")


def _stix_ts(v) -> str:
    s = str(v).replace("+00:00", "")
    s = re.sub(r"\.\d+", "", s)
    if "T" not in s:
        s = s.replace(" ", "T")
    return s.rstrip("Z") + ".000Z"


def render(data: dict, fmt: str, html: str = "") -> tuple[bytes, str, str]:  # html kept for compatibility
    """Returns (content, filename, mime type)."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(ORDER)}")
    if fmt == "html":
        # Always render from this data, so a share-safe export can never carry full-detail HTML
        from ..report import render_html
        body = render_html(data)[0].encode("utf-8")
    elif fmt == "pdf":
        from .pdf import to_pdf
        body = to_pdf(data)
    elif fmt == "docx":
        from .docx import to_docx
        body = to_docx(data)
    elif fmt == "xlsx":
        from .xlsx import to_xlsx
        body = to_xlsx(data)
    else:
        body = {"md": to_markdown, "stix": to_stix, "csv": to_csv, "json": to_json, "blocklist": to_blocklist}[fmt](data)
    return body, filename(data, fmt), FORMATS[fmt][1]


def available() -> dict[str, bool]:
    ok = {k: True for k in ORDER}
    for fmt, mod in (("pdf", "reportlab"), ("docx", "docx"), ("xlsx", "openpyxl")):
        try:
            __import__(mod)
        except ImportError:
            ok[fmt] = False
    return ok
