"""Editable Word report (python-docx). Same structure as the PDF, so an analyst
can add notes and conclusions before it goes to leadership or a client."""
from __future__ import annotations

import io

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor, Inches

from . import clean, grouped_entities, kpis, request_text, result_text, tlp, ts

INK = RGBColor(0x11, 0x18, 0x20)
MUTED = RGBColor(0x4A, 0x56, 0x62)
GREEN = RGBColor(0x1F, 0x9D, 0x5C)
SEV = {"critical": RGBColor(0xC6, 0x28, 0x28), "high": RGBColor(0xD9, 0x66, 0x1F),
       "medium": RGBColor(0xB8, 0x86, 0x0B), "low": RGBColor(0x4F, 0x7A, 0xA6), "none": MUTED}


def _shade(cell, hex_fill: str):
    tc = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tc.append(shd)


def _run(p, text, bold=False, color=None, size=None, mono=False):
    r = p.add_run(clean(text))
    r.bold = bold
    if color is not None:
        r.font.color.rgb = color
    if size:
        r.font.size = Pt(size)
    if mono:
        r.font.name = "Consolas"
    return r


def _table(doc, headers, rows, widths=None, mono_cols=()):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.LEFT
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        c.text = ""
        _run(c.paragraphs[0], h, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF), size=8)
        _shade(c, "111820")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            _run(cells[i].paragraphs[0], v, size=8, mono=i in mono_cols)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
    return t


def _banner(doc, data):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _run(p, f"{tlp(data)} · " + ("SHARE-SAFE (REDACTED)" if data["meta"]["mode"] == "share" else "CONTAINS INTERNAL LOG DATA"),
         bold=True, color=GREEN, size=9)


def to_docx(data: dict) -> bytes:
    doc = Document()
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Inches(0.8)
    styles = doc.styles
    styles["Normal"].font.name = "Calibri"
    styles["Normal"].font.size = Pt(10)
    m, st = data["meta"], data["story"]
    hp = sec.header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _run(hp, f"{tlp(data)} · SPOOR hunt report", bold=True, color=GREEN, size=8)

    _banner(doc, data)
    t = doc.add_paragraph()
    _run(t, "SPOOR", bold=True, color=GREEN, size=11)
    doc.add_heading("Agentic Attack Hunt Report", 0)
    p = doc.add_paragraph()
    _run(p, f"Data window {ts(m['range'][0])} to {ts(m['range'][1])} · {m['event_count']:,} events from "
            f"{len(m['files'])} files · generated {ts(m['generated'])} by SPOOR {m['version']}", color=MUTED, size=9)

    doc.add_heading("Executive summary", 1)
    for b in st["bottom_line"]:
        doc.add_paragraph(clean(b), style="List Bullet")
    k = doc.add_table(rows=2, cols=5)
    for i, (v, l) in enumerate(kpis(data)):
        _run(k.rows[0].cells[i].paragraphs[0], v, bold=True, size=16)
        _run(k.rows[1].cells[i].paragraphs[0], l, color=MUTED, size=8)
        _shade(k.rows[0].cells[i], "F4F6F8")
        _shade(k.rows[1].cells[i], "F4F6F8")

    if st["actions"]:
        doc.add_heading("Priority actions", 2)
        for a in st["actions"]:
            p = doc.add_paragraph(style="List Number")
            _run(p, "NOW  " if a["when"] == "now" else "SOON  ", bold=True, color=SEV["critical"] if a["when"] == "now" else MUTED)
            _run(p, a["title"], bold=True)
            _run(p, " - " + a["detail"])
    if st["coverage"]["gaps"]:
        doc.add_heading("What SPOOR couldn't see", 2)
        for g in st["coverage"]["gaps"]:
            p = doc.add_paragraph(style="List Bullet")
            _run(p, g["title"] + ": ", bold=True)
            _run(p, g["detail"])

    doc.add_heading("Analyst notes", 2)
    p = doc.add_paragraph()
    _run(p, "[Add your assessment, scope and conclusions here before sharing.]", color=MUTED)

    for s in st["stories"]:
        doc.add_heading(f"Storyline: {clean(s['entity'])} ({s['score']}/100)", 1)
        p = doc.add_paragraph()
        _run(p, s["headline"], color=MUTED)
        _table(doc, ["Time (UTC)", "Stage", "What happened"],
               [[ts(x["time"]), x["stage"], f"[{x['severity'].upper()}] {x['title']} - {x['detail']}"] for x in s["steps"]],
               widths=[1.4, 1.3, 4.2])
        rows = [[f"{r['detector']} · {r['title']}", f"+{r['points']}"] for r in s["why"]["rows"]]
        if s["why"]["bonus"]:
            rows.append(["Three or more independent behaviors agree", f"+{s['why']['bonus']}"])
        rows.append(["Total" + (" (capped at 100)" if s["why"]["raw"] > 100 else ""), str(s["score"])])
        doc.add_paragraph()
        _table(doc, ["Why this score", "Points"], rows, widths=[5.9, 1.0])

    doc.add_heading("Sources ranked", 1)
    _table(doc, ["Score", "Source", "Verdict", "Detectors", "Events"],
           [[str(e["score"]), e["entity"], e["verdict"], " ".join(e["detectors"]), f"{e['events']:,}"] for e in grouped_entities(data, 50)],
           widths=[0.6, 1.6, 1.5, 2.4, 0.8], mono_cols=(1,))

    doc.add_heading("Findings", 1)
    for f in data["findings"][:80]:
        p = doc.add_paragraph()
        _run(p, f"[{f['severity'].upper()}] ", bold=True, color=SEV.get(f["severity"], MUTED))
        _run(p, f["title"], bold=True)
        _run(p, "  " + f["entity"], mono=True, size=9, color=MUTED)
        if f["suppressed"]:
            _run(p, "  (suppressed by allowlist)", color=MUTED, size=9)
        doc.add_paragraph(clean(f["summary"]))
        p = doc.add_paragraph()
        _run(p, f"{f['detector']} · confidence {f['confidence']} · ATT&CK {', '.join(f['attack']) or '-'} · source: {f['ref']} · "
                f"{ts(f['first_seen'])} -> {ts(f['last_seen'], True)}", color=MUTED, size=8)
        if f["evidence"]:
            _table(doc, ["Time (UTC)", "Source", "Request", "Result", "User"],
                   [[ts(ev["ts"]), ev["src"], request_text(ev)[:160], result_text(ev), ev.get("user", "")] for ev in f["evidence"][:6]],
                   widths=[1.3, 1.1, 2.9, 0.5, 1.4], mono_cols=(1, 2))

    if data.get("injection") is not None:
        doc.add_heading("Prompt injection in content", 1)
        flagged = [d for d in data["injection"] if d["hits"]]
        if not flagged:
            doc.add_paragraph("No hidden instructions found in the content scanned.")
        for d in flagged:
            p = doc.add_paragraph()
            _run(p, f"[{d['severity'].upper()}] ", bold=True, color=SEV.get(d["severity"], MUTED))
            _run(p, d["name"], mono=True)
            for h in d["hits"]:
                q = doc.add_paragraph(style="List Bullet")
                _run(q, f"{h['check']} {h['title']}: ", bold=True)
                _run(q, h["excerpt"], mono=True, size=8)

    doc.add_heading("Appendix - inputs and detectors", 1)
    _table(doc, ["File", "Read as", "Events", "Notes"],
           [[f["name"], f.get("format_label", f["format"]), f"{f['events']:,}", "; ".join(f.get("warnings") or [])] for f in m["files"]],
           widths=[1.9, 1.9, 0.8, 2.3])
    doc.add_paragraph()
    _table(doc, ["ID", "Looks for", "From"], [[d["id"], f"{d['name']} - {d['desc']}", d["ref"]] for d in data["detectors"]],
           widths=[0.8, 5.0, 1.1])
    p = doc.add_paragraph()
    _run(p, "Behaviors from FBI FLASH-20261113-001 (13 Nov 2026) and IC3 PSA I-120526-PSA (5 Dec 2026). Produced locally by "
            "SPOOR; findings are leads for investigation, not proof of compromise.", color=MUTED, size=8)
    doc.core_properties.title = "SPOOR agentic attack hunt report"
    doc.core_properties.subject = tlp(data)
    doc.core_properties.author = f"SPOOR {m['version']}"
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
