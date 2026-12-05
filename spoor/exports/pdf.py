"""Professional PDF report (reportlab, pure Python - no browser or system libraries).

Security: every string from the data is XML-escaped before it reaches
reportlab's Paragraph mini-markup, so log content can't inject markup or links.
"""
from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Circle, Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, NextPageTemplate,
                                PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle)

from . import clean, grouped_entities, kpis, request_text, result_text, tlp, ts

W, H = LETTER
INK = colors.HexColor("#111820")
INK2 = colors.HexColor("#4a5662")
INK3 = colors.HexColor("#7d8994")
RULE = colors.HexColor("#d9dee3")
PANEL = colors.HexColor("#f4f6f8")
DARK = colors.HexColor("#0b1016")
GREEN = colors.HexColor("#1f9d5c")
GREEN_LT = colors.HexColor("#3ddc84")
SEV = {"critical": colors.HexColor("#c62828"), "high": colors.HexColor("#d9661f"),
       "medium": colors.HexColor("#b8860b"), "low": colors.HexColor("#4f7aa6"), "none": INK3}
SERIES_OTHER = colors.HexColor("#338ced")
SERIES_FLAG = colors.HexColor("#e76624")

_MAP = {"→": "->", "⟨": "<", "⟩": ">", "…": "...", "≤": "<=", "≥": ">=",
        "·": "·", "✓": "v", "✕": "x"}


def P(text, style) -> Paragraph:
    t = clean(text)
    for a, b in _MAP.items():
        t = t.replace(a, b)
    # Helvetica covers Windows-1252; anything else becomes '?', never a crash
    t = t.encode("cp1252", "replace").decode("cp1252")
    return Paragraph(escape(t), style)


def Pm(markup, style) -> Paragraph:
    """Paragraph from markup we wrote ourselves (data parts already escaped by the caller)."""
    return Paragraph(markup, style)


def e(text) -> str:
    t = clean(text)
    for a, b in _MAP.items():
        t = t.replace(a, b)
    return escape(t.encode("cp1252", "replace").decode("cp1252"))


S = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=INK, spaceAfter=10),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=INK, spaceBefore=12, spaceAfter=6),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=INK, spaceBefore=6, spaceAfter=2),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK),
    "muted": ParagraphStyle("muted", fontName="Helvetica", fontSize=8.5, leading=12, textColor=INK2),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=7.5, leading=10, textColor=INK2),
    "mono": ParagraphStyle("mono", fontName="Courier", fontSize=7.2, leading=9.2, textColor=INK),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8, leading=10.5, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8, leading=10.5, textColor=INK),
    "th": ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=7.5, leading=10, textColor=INK2),
    "bullet": ParagraphStyle("bullet", fontName="Helvetica", fontSize=10, leading=14.5, textColor=INK, leftIndent=12,
                             bulletIndent=0, spaceAfter=3),
    "kpi_v": ParagraphStyle("kpi_v", fontName="Helvetica-Bold", fontSize=17, leading=20, textColor=INK),
    "kpi_l": ParagraphStyle("kpi_l", fontName="Helvetica", fontSize=7.5, leading=9.5, textColor=INK2),
}


def _table(rows, widths, header=True, zebra=True, extra=None):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), PANEL), ("LINEBELOW", (0, 0), (-1, 0), 0.8, INK3)]
    if zebra:
        for i in range(2 if header else 1, len(rows), 2):
            style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fafbfc")))
    t.setStyle(TableStyle(style + (extra or [])))
    return t


def _sev_tag(sev: str) -> str:
    c = SEV.get(sev, INK3).hexval()[2:]
    return f'<font color="#{c}"><b>● {sev.upper()}</b></font>'


# ------------------------------------------------------------------ page furniture
def _cover(canvas, doc, data):
    canvas.saveState()
    canvas.setFillColor(DARK)
    canvas.rect(0, 0, W, H, stroke=0, fill=1)
    # faint track motif
    canvas.setFillColor(colors.HexColor("#13202b"))
    for i in range(14):
        x, y = 60 + i * 38, 120 + (i % 2) * 22 + i * 14
        canvas.circle(x, y, 7 if i % 3 else 10, stroke=0, fill=1)
    banner = tlp(data)
    canvas.setFillColor(GREEN)
    canvas.rect(0, H - 26, W, 26, stroke=0, fill=1)
    canvas.rect(0, 0, W, 26, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 9)
    for y in (H - 17, 9):
        canvas.drawCentredString(W / 2, y, f"{banner}  ·  " + ("SHARE-SAFE (REDACTED)" if data["meta"]["mode"] == "share"
                                                                   else "CONTAINS INTERNAL LOG DATA - HANDLE ACCORDINGLY"))
    # brand
    canvas.setFillColor(GREEN_LT)
    for cx, cy, r in ((72, H - 110, 6), (86, H - 96, 6), (100, H - 82, 6)):
        canvas.circle(cx, cy, r, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 15)
    canvas.drawString(118, H - 102, "S P O O R")
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#9aa7b4"))
    canvas.drawString(118, H - 116, "Local agentic-attack hunt")
    # title block
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 30)
    canvas.drawString(66, H - 250, "Agentic Attack")
    canvas.drawString(66, H - 286, "Hunt Report")
    canvas.setFillColor(GREEN_LT)
    canvas.rect(66, H - 306, 64, 3, stroke=0, fill=1)
    m = data["meta"]
    ents = data["entities"]
    likely = sum(1 for x in ents if x["score"] >= 70)
    susp = sum(1 for x in ents if 40 <= x["score"] < 70)
    verdict = (f"{likely} source{'s' if likely != 1 else ''} likely agentic" if likely else
               f"{susp} source{'s' if susp != 1 else ''} suspicious" if susp else "No agentic pattern found")
    canvas.setFont("Helvetica-Bold", 16)
    canvas.setFillColor(colors.HexColor("#ff8a65") if (likely or susp) else GREEN_LT)
    canvas.drawString(66, H - 340, verdict)
    canvas.setFont("Helvetica", 10)
    canvas.setFillColor(colors.HexColor("#c9d3dc"))
    lines = [
        f"Data window   {ts(m['range'][0])}  to  {ts(m['range'][1])}",
        f"Analyzed      {m['event_count']:,} events from {len(m['files'])} file{'s' if len(m['files']) != 1 else ''}",
        f"Generated     {ts(m['generated'])} by SPOOR {m['version']}",
        f"Sensitivity   {(m.get('settings') or {}).get('sensitivity', 'balanced')}",
    ]
    for i, ln in enumerate(lines):
        canvas.setFont("Courier", 9.5)
        canvas.drawString(66, H - 380 - i * 16, ln)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#7d8994"))
    canvas.drawString(66, 60, "Behaviors drawn from FBI FLASH-20261113-001 (13 Nov 2026) and IC3 PSA I-120526-PSA (5 Dec 2026).")
    canvas.drawString(66, 48, "Produced on the analyst's own machine. SPOOR detects; it does not block, scan or contact anything.")
    canvas.restoreState()


def _page(canvas, doc, data):
    canvas.saveState()
    banner = tlp(data) + ("  ·  SHARE-SAFE" if data["meta"]["mode"] == "share" else "  ·  CONTAINS INTERNAL LOG DATA")
    canvas.setFillColor(GREEN)
    canvas.rect(0, H - 18, W, 18, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 7.5)
    canvas.drawCentredString(W / 2, H - 12, banner)
    canvas.setStrokeColor(RULE)
    canvas.line(54, 40, W - 54, 40)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(INK3)
    canvas.drawString(54, 28, f"SPOOR {data['meta']['version']}  ·  Agentic attack hunt report  ·  {ts(data['meta']['generated'])}")
    canvas.drawRightString(W - 54, 28, f"Page {doc.page}")
    canvas.restoreState()


# ------------------------------------------------------------------ sections
def _kpi_row(data):
    cells = []
    for v, l in kpis(data):
        cells.append([P(v, S["kpi_v"]), P(l, S["kpi_l"])])
    t = Table([cells], colWidths=[(W - 108) / 5] * 5)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PANEL), ("BOX", (0, 0), (-1, -1), 0.5, RULE),
                           ("INNERGRID", (0, 0), (-1, -1), 2, colors.white), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    return t


def _chart(data):
    b = (data.get("chart") or {}).get("buckets") or []
    width, height = W - 108, 150
    d = Drawing(width, height + 24)
    if not b:
        d.add(String(0, height / 2, "No timestamped events to chart.", fontName="Helvetica", fontSize=8, fillColor=INK3))
        return d
    L, B = 34, 18
    mx = max(1, max(x["flagged"] + x["other"] for x in b))
    import math
    p = 10 ** math.floor(math.log10(mx))
    nice = next(m * p for m in (1, 2, 5, 10) if m * p >= mx)
    y = lambda v: B + (height - B - 4) * v / nice  # noqa: E731
    for k in range(5):
        v = nice * k / 4
        d.add(Line(L, y(v), width, y(v), strokeColor=RULE, strokeWidth=0.4))
        d.add(String(L - 4, y(v) - 2.5, f"{int(v):,}", fontName="Helvetica", fontSize=6.5, fillColor=INK3, textAnchor="end"))
    bw = (width - L) / len(b)
    for i, x in enumerate(b):
        x0 = L + i * bw + 0.6
        w = max(0.6, bw - 1.2)
        if x["flagged"]:
            d.add(Rect(x0, y(0), w, y(x["flagged"]) - y(0), fillColor=SERIES_FLAG, strokeColor=None))
        if x["other"]:
            gap = 1 if x["flagged"] else 0
            d.add(Rect(x0, y(x["flagged"]) + gap, w, y(x["flagged"] + x["other"]) - y(x["flagged"]) - gap,
                       fillColor=SERIES_OTHER, strokeColor=None))
    for k in range(5):
        i = min(len(b) - 1, round((len(b) - 1) * k / 4))
        d.add(String(L + i * bw + bw / 2, 4, (b[i]["start"] or "")[5:16].replace("T", " "), fontName="Helvetica",
                     fontSize=6.5, fillColor=INK3, textAnchor="start" if k == 0 else "end" if k == 4 else "middle"))
    d.add(Rect(L, height + 12, 8, 3, fillColor=SERIES_FLAG, strokeColor=None))
    d.add(String(L + 12, height + 10, "From flagged sources", fontName="Helvetica", fontSize=7, fillColor=INK2))
    d.add(Rect(L + 110, height + 12, 8, 3, fillColor=SERIES_OTHER, strokeColor=None))
    d.add(String(L + 122, height + 10, "All other traffic", fontName="Helvetica", fontSize=7, fillColor=INK2))
    return d


def _stage_strip(stages):
    width = W - 108
    d = Drawing(width, 26)
    n = max(1, len(stages))
    step = width / n
    for i, s in enumerate(stages):
        cx = i * step + step / 2
        if i < n - 1:
            d.add(Line(cx + 6, 17, cx + step - 6, 17, strokeColor=RULE, strokeWidth=1.2))
        d.add(Circle(cx, 17, 4.5, fillColor=SEV["critical"] if s in ("Initial access", "Persistence & privilege")
                     else SEV["high"] if s in ("Credential access", "Command & control", "Staging") else INK2,
                     strokeColor=None))
        d.add(String(cx, 3, s, fontName="Helvetica", fontSize=6.3, fillColor=INK2, textAnchor="middle"))
    return d


def to_pdf(data: dict) -> bytes:
    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=LETTER, leftMargin=54, rightMargin=54, topMargin=46, bottomMargin=52,
                          title="SPOOR agentic attack hunt report", author="SPOOR", subject=tlp(data),
                          creator=f"SPOOR {data['meta']['version']}")
    frame = Frame(54, 52, W - 108, H - 98, id="body")
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[Frame(0, 0, W, H, id="c")], onPage=lambda c, d: _cover(c, d, data)),
        PageTemplate(id="body", frames=[frame], onPage=lambda c, d: _page(c, d, data)),
    ])
    st = data["story"]
    m = data["meta"]
    flow = [NextPageTemplate("body"), PageBreak()]

    # -------------------------------------------- executive summary
    flow += [P("Executive summary", S["h1"])]
    for b in st["bottom_line"]:
        flow.append(Pm(e(b), S["bullet"]) if False else Paragraph(e(b), S["bullet"], bulletText="•"))
    flow += [Spacer(1, 10), _kpi_row(data), Spacer(1, 6)]
    if st["actions"]:
        flow.append(P("Priority actions", S["h2"]))
        rows = [[P("#", S["th"]), P("When", S["th"]), P("Action", S["th"])]]
        for i, a in enumerate(st["actions"], 1):
            when = '<font color="#c62828"><b>NOW</b></font>' if a["when"] == "now" else '<font color="#4a5662"><b>SOON</b></font>'
            rows.append([P(str(i), S["cellb"]), Pm(when, S["cell"]),
                         Pm(f"<b>{e(a['title'])}</b><br/>{e(a['detail'])}", S["cell"])])
        flow.append(_table(rows, [22, 42, W - 108 - 64]))
    if st["coverage"]["gaps"]:
        flow.append(P("What SPOOR couldn't see", S["h2"]))
        flow.append(P("These blind spots limit what this report can rule out. Adding these sources makes the next hunt stronger.", S["muted"]))
        flow.append(Spacer(1, 4))
        rows = [[P(g["title"], S["cellb"]), P(g["detail"], S["cell"])] for g in st["coverage"]["gaps"]]
        flow.append(_table(rows, [130, W - 108 - 130], header=False))
    if st["proxy"]["rewritten"] or st["proxy"]["warnings"]:
        flow.append(P("Load balancers and proxies", S["h3"]))
        if st["proxy"]["rewritten"]:
            flow.append(P(f"{st['proxy']['rewritten']:,} requests arrived through a proxy or load balancer "
                          f"({', '.join(p['ip'] for p in st['proxy']['proxies'])}); SPOOR used the real client address "
                          "from the forwarded-for header for those.", S["muted"]))
        for w in st["proxy"]["warnings"]:
            flow.append(P("Warning: " + w, S["muted"]))

    # -------------------------------------------- activity
    flow += [CondPageBreak(260), P("Activity over time", S["h2"]),
             P("Events per interval across every file. Orange is traffic from sources scored 40 or higher.", S["muted"]),
             Spacer(1, 6), _chart(data)]

    # -------------------------------------------- sources
    flow += [CondPageBreak(220), Spacer(1, 10), P("Sources ranked", S["h2"]),
             P("Each source is scored 0-100 on independent behaviors. Several different behaviors agreeing on one "
               "source is what separates an automated agent from a noisy client.", S["muted"]), Spacer(1, 6)]
    rows = [[P("Score", S["th"]), P("Source", S["th"]), P("Verdict", S["th"]), P("Detectors", S["th"]),
             P("Events", S["th"]), P("Accounts", S["th"])]]
    ents = grouped_entities(data, 40)
    extra = []
    for i, x in enumerate(ents, 1):
        col = SEV["critical"] if x["score"] >= 70 else SEV["high"] if x["score"] >= 40 else SEV["medium"] if x["score"] >= 15 else INK3
        rows.append([Pm(f"<font color='#{col.hexval()[2:]}'><b>{x['score']}</b></font>", S["cell"]), P(x["entity"], S["mono"]),
                     P(x["verdict"], S["cell"]), P(" ".join(x["detectors"]) + (("  (suppressed: " + " ".join(x["suppressed"]) + ")") if x["suppressed"] else ""), S["small"]),
                     P(f"{x['events']:,}", S["cell"]), P(str(x["users"] or ""), S["cell"])])
    if len(ents) > 0:
        flow.append(_table(rows, [38, 112, 100, 150, 50, 54], extra=extra))
    else:
        flow.append(P("No source triggered a detector.", S["body"]))
    if any(x.get("cluster") == "group" for x in ents):
        g = next(x for x in ents if x.get("cluster") == "group")
        flow.append(P("Spray cluster members: " + ", ".join(g["members"]), S["small"]))

    # -------------------------------------------- storylines
    if st["stories"]:
        flow += [PageBreak(), P("Attack storylines", S["h1"]),
                 P("What each high-scoring source did, in order. Every step links to a finding with evidence later in this report.", S["muted"])]
        for s in st["stories"]:
            head = [Pm(f"<font size=12><b>{e(s['entity'])}</b></font>  "
                       f"<font color='#{SEV['critical' if s['score'] >= 70 else 'high'].hexval()[2:]}'><b>{s['score']}/100 · {e(s['verdict'])}</b></font>",
                       S["body"]), Spacer(1, 2), P(s["headline"], S["muted"]), Spacer(1, 4), _stage_strip(s["stages"])]
            rows = [[P("Time (UTC)", S["th"]), P("Stage", S["th"]), P("What happened", S["th"])]]
            for x in s["steps"]:
                rows.append([P(ts(x["time"]), S["cell"]), P(x["stage"], S["cell"]),
                             Pm(f"{_sev_tag(x['severity'])}  <b>{e(x['title'])}</b><br/>{e(x['detail'])}", S["cell"])])
            why = s["why"]
            wrows = [[P("Why this score", S["th"]), P("Points", S["th"])]]
            wrows += [[Pm(f"{e(r['detector'])} · {e(r['title'])}", S["cell"]), P(f"+{r['points']}", S["cell"])] for r in why["rows"]]
            if why["bonus"]:
                wrows.append([P("Three or more independent behaviors agree", S["cell"]), P(f"+{why['bonus']}", S["cell"])])
            wrows.append([Pm(f"<b>Total</b>{' (capped at 100)' if why['raw'] > 100 else ''}", S["cell"]),
                          Pm(f"<b>{s['score']}</b>", S["cell"])])
            flow += [Spacer(1, 10), KeepTogether(head), Spacer(1, 6),
                     _table(rows, [92, 92, W - 108 - 184]), Spacer(1, 6),
                     _table(wrows, [W - 108 - 60, 60], zebra=False), Spacer(1, 14)]

    # -------------------------------------------- findings
    flow += [PageBreak(), P("Findings", S["h1"]),
             P("Ordered by severity. Suppressed findings matched your allowlist and are listed so nothing is hidden silently.", S["muted"])]
    for f in data["findings"][:80]:
        sup = "  <font color='#7d8994'>(suppressed by allowlist)</font>" if f["suppressed"] else ""
        block = [Spacer(1, 8),
                 Pm(f"{_sev_tag(f['severity'])}  <b>{e(f['title'])}</b>  <font face='Courier' size=8>{e(f['entity'])}</font>{sup}", S["body"]),
                 Spacer(1, 2), P(f["summary"], S["body"]), Spacer(1, 2),
                 P(f"{f['detector']}  ·  confidence {f['confidence']}  ·  ATT&CK {', '.join(f['attack']) or '-'}  ·  "
                   f"source: {f['ref']}  ·  {ts(f['first_seen'])} -> {ts(f['last_seen'], True)}  ·  {f['count']:,} events", S["small"])]
        if f["evidence"]:
            rows = [[P("Time (UTC)", S["th"]), P("Source", S["th"]), P("Request", S["th"]), P("Result", S["th"]), P("User", S["th"])]]
            for ev in f["evidence"][:6]:
                rows.append([P(ts(ev["ts"]), S["mono"]), P(ev["src"], S["mono"]), P(request_text(ev)[:180], S["mono"]),
                             P(result_text(ev), S["mono"]), P(ev.get("user", ""), S["mono"])])
            block += [Spacer(1, 4), _table(rows, [94, 70, 188, 38, 114])]
        flow.append(KeepTogether(block[:6]))
        flow += block[6:]
    if len(data["findings"]) > 80:
        flow.append(P(f"{len(data['findings']) - 80} more findings in the interactive report and Excel export.", S["small"]))

    # -------------------------------------------- prompt injection
    if data.get("injection") is not None:
        flow += [CondPageBreak(200), P("Prompt injection in content", S["h1"]),
                 P("Emails, tickets and documents your AI tools might read. Text is shown inert; invisible characters appear as <U+...>.", S["muted"])]
        flagged = [d for d in data["injection"] if d["hits"]]
        if not flagged:
            flow.append(P("No hidden instructions found in the content scanned.", S["body"]))
        for d in flagged:
            flow += [Spacer(1, 8), Pm(f"{_sev_tag(d['severity'])}  <font face='Courier' size=8.5>{e(d['name'])}</font>", S["body"])]
            for h in d["hits"]:
                flow += [Spacer(1, 2), Pm(f"<b>{e(h['check'])} · {e(h['title'])}</b>", S["cell"]),
                         Table([[P(h["excerpt"], S["mono"])]], colWidths=[W - 108],
                               style=TableStyle([("BACKGROUND", (0, 0), (-1, -1), PANEL), ("BOX", (0, 0), (-1, -1), 0.4, RULE)])),
                         P(h["location"], S["small"])]

    # -------------------------------------------- appendix
    flow += [PageBreak(), P("Appendix A - Inputs and settings", S["h1"])]
    rows = [[P("File", S["th"]), P("Read as", S["th"]), P("Events", S["th"]), P("Skipped", S["th"]), P("Notes", S["th"])]]
    for f in m["files"]:
        notes = "; ".join(f.get("warnings") or []) or ("unmapped columns: " + ", ".join(f.get("unmapped_columns")[:6]) if f.get("unmapped_columns") else "")
        rows.append([P(f["name"], S["mono"]), P(f.get("format_label", f["format"]), S["cell"]), P(f"{f['events']:,}", S["cell"]),
                     P(f"{f.get('skipped', 0):,}", S["cell"]), P(notes, S["small"])])
    flow.append(_table(rows, [130, 120, 50, 46, W - 108 - 346]))
    sset = m.get("settings") or {}
    sets_txt = ", ".join("%s (%d)" % (x["name"], x["size"]) for x in m["ioc_sets"])
    flow += [Spacer(1, 8), P("Settings used", S["h3"]),
             P(f"Sensitivity: {sset.get('sensitivity', 'balanced')} - {sset.get('sensitivity_help', '')}  "
               f"Allowlist entries: {sset.get('allowlisted', 0)}.  Trusted proxies: {sset.get('trusted_proxies', 0)}.  "
               f"Indicator sets: {sets_txt}.", S["muted"])]
    flow += [Spacer(1, 6), P("Appendix B - Detectors", S["h2"])]
    rows = [[P("ID", S["th"]), P("Looks for", S["th"]), P("From", S["th"])]]
    rows += [[P(d["id"], S["mono"]), P(f"{d['name']} - {d['desc']}", S["cell"]), P(d["ref"], S["cell"])] for d in data["detectors"]]
    flow.append(_table(rows, [52, W - 108 - 122, 70]))
    flow += [Spacer(1, 10), P("Sources", S["h3"]),
             P("FBI FLASH-20261113-001, Threat Overview of ARTEX Autonomous Penetration Testing Framework (13 Nov 2026), TLP:CLEAR.", S["small"]),
             P("IC3 PSA I-120526-PSA, Cyber Actors Use Super Intelligence to Automate Attacks Against US Government and "
               "Private Sector (5 Dec 2026), ic3.gov/PSA/2026/PSA261205.", S["small"]),
             Spacer(1, 6),
             P("About this report: produced locally by SPOOR on the analyst's machine; no log data was sent anywhere. Findings are "
               "leads for investigation, not proof of compromise. Indicator matches are historical, and cloud and proxy addresses "
               "are reassigned; corroborate before blocking.", S["small"])]
    doc.build(flow)
    return buf.getvalue()
