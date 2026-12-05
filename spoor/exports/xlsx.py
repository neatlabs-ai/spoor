"""Excel workbook export (openpyxl).

Security: openpyxl treats any string starting with '=' as a formula. Every
cell value is set as explicit text, so a log value like =HYPERLINK(...) is
shown, never run. Illegal XML control characters are stripped.
"""
from __future__ import annotations

import io

from openpyxl import Workbook
from openpyxl.formatting.rule import DataBarRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from . import clean, kpis, request_text, result_text, tlp, ts

HEAD_FILL = PatternFill("solid", fgColor="111820")
HEAD_FONT = Font(bold=True, color="FFFFFF")
BANNER_FILL = PatternFill("solid", fgColor="1F9D5C")
SEV_FILL = {"critical": "F8D7D7", "high": "FCE3CF", "medium": "FBF0CC", "low": "DCE8F4"}
THIN = Border(bottom=Side(style="thin", color="D9DEE3"))
WRAP = Alignment(wrap_text=True, vertical="top")


def _set(cell, value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        cell.value = value
        return
    s = clean(value)
    cell.value = s
    if s[:1] in ("=", "+", "-", "@"):
        cell.data_type = "s"          # store as text, never a formula
        cell.quotePrefix = True


def _sheet(wb, title, headers, rows, widths, banner=None, freeze="A3"):
    ws = wb.create_sheet(title)
    r0 = 1
    if banner:
        ws.cell(row=1, column=1, value=banner).font = Font(bold=True, color="FFFFFF")
        for c in range(1, len(headers) + 1):
            ws.cell(row=1, column=c).fill = BANNER_FILL
        r0 = 2
    for c, h in enumerate(headers, 1):
        cell = ws.cell(row=r0, column=c, value=h)
        cell.fill, cell.font = HEAD_FILL, HEAD_FONT
        cell.alignment = Alignment(vertical="center")
    for r, row in enumerate(rows, r0 + 1):
        for c, v in enumerate(row, 1):
            cell = ws.cell(row=r, column=c)
            _set(cell, v)
            cell.alignment = WRAP
            cell.border = THIN
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    if rows:
        ws.auto_filter.ref = f"A{r0}:{get_column_letter(len(headers))}{r0 + len(rows)}"
    ws.freeze_panes = ws.cell(row=r0 + 1, column=1)
    return ws, r0


def to_xlsx(data: dict) -> bytes:
    wb = Workbook()
    m, st = data["meta"], data["story"]
    banner = f"{tlp(data)} - " + ("SHARE-SAFE (redacted)" if m["mode"] == "share" else "CONTAINS INTERNAL LOG DATA")

    # ---------------------------------------------------------------- summary
    ws = wb.active
    ws.title = "Summary"
    ws["A1"] = banner
    ws["A1"].font = Font(bold=True, color="FFFFFF")
    for c in "ABCDE":
        ws[f"{c}1"].fill = BANNER_FILL
    ws["A3"] = "SPOOR agentic attack hunt report"
    ws["A3"].font = Font(bold=True, size=16)
    _set(ws["A4"], f"Generated {ts(m['generated'])} by SPOOR {m['version']} · data window {ts(m['range'][0])} to {ts(m['range'][1])}")
    ws["A4"].font = Font(color="4A5662")
    for i, (v, l) in enumerate(kpis(data)):
        col = get_column_letter(i + 1)
        ws[f"{col}6"] = v
        ws[f"{col}6"].font = Font(bold=True, size=18)
        ws[f"{col}7"] = l
        ws[f"{col}7"].font = Font(color="4A5662", size=9)
    ws["A9"] = "Bottom line"
    ws["A9"].font = Font(bold=True, size=12)
    r = 10
    for b in st["bottom_line"]:
        _set(ws.cell(row=r, column=1), "• " + b)
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=5)
        ws.cell(row=r, column=1).alignment = WRAP
        ws.row_dimensions[r].height = 30
        r += 1
    r += 1
    ws.cell(row=r, column=1, value="Priority actions").font = Font(bold=True, size=12)
    r += 1
    for i, a in enumerate(st["actions"], 1):
        _set(ws.cell(row=r, column=1), f"{i}. [{a['when'].upper()}] {a['title']}")
        ws.cell(row=r, column=1).font = Font(bold=True, color="C62828" if a["when"] == "now" else "111820")
        _set(ws.cell(row=r + 1, column=1), a["detail"])
        ws.merge_cells(start_row=r + 1, start_column=1, end_row=r + 1, end_column=5)
        ws.cell(row=r + 1, column=1).alignment = WRAP
        ws.row_dimensions[r + 1].height = 30
        r += 2
    if st["coverage"]["gaps"]:
        r += 1
        ws.cell(row=r, column=1, value="What SPOOR couldn't see").font = Font(bold=True, size=12)
        r += 1
        for g in st["coverage"]["gaps"]:
            _set(ws.cell(row=r, column=1), f"{g['title']}: {g['detail']}")
            ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=5)
            ws.cell(row=r, column=1).alignment = WRAP
            ws.row_dimensions[r].height = 30
            r += 1
    for col in "ABCDE":
        ws.column_dimensions[col].width = 26

    # ---------------------------------------------------------------- sources
    rows = [[e["score"], e["entity"], e["verdict"] + (" (spray cluster member)" if e.get("cluster") else ""),
             " ".join(e["detectors"]), " ".join(e["suppressed"]),
             e["events"], e["users"], ts(e["first_seen"]), ts(e["last_seen"]), " | ".join(e["user_agents"][:3])]
            for e in data["entities"]]
    ws, r0 = _sheet(wb, "Sources", ["Score", "Source", "Verdict", "Detectors", "Suppressed", "Events", "Accounts",
                                    "First seen (UTC)", "Last seen (UTC)", "User agents"],
                    rows, [8, 22, 22, 34, 14, 10, 10, 20, 20, 60], banner)
    if rows:
        ws.conditional_formatting.add(f"A{r0 + 1}:A{r0 + len(rows)}",
                                      DataBarRule(start_type="num", start_value=0, end_type="num", end_value=100, color="E76624"))

    # ---------------------------------------------------------------- storylines
    rows = []
    for s in st["stories"]:
        for x in s["steps"]:
            rows.append([s["entity"], s["score"], ts(x["time"]), x["stage"], x["severity"], x["detector"], x["title"], x["detail"]])
    if rows:
        _sheet(wb, "Storylines", ["Source", "Score", "Time (UTC)", "Stage", "Severity", "Detector", "What happened", "Detail"],
               rows, [20, 8, 20, 22, 10, 10, 40, 80], banner)

    # ---------------------------------------------------------------- findings
    rows = [[f["severity"], f["detector"], f["title"], f["entity"], f["confidence"], f["count"], ts(f["first_seen"]),
             ts(f["last_seen"]), "yes" if f["suppressed"] else "", ", ".join(f["attack"]), f["ref"], f["summary"]]
            for f in data["findings"]]
    ws, r0 = _sheet(wb, "Findings", ["Severity", "Detector", "Title", "Entity", "Confidence", "Events", "First seen (UTC)",
                                     "Last seen (UTC)", "Suppressed", "ATT&CK", "Source", "Summary"],
                    rows, [10, 10, 36, 22, 11, 9, 20, 20, 11, 18, 18, 90], banner)
    for i, f in enumerate(data["findings"]):
        ws.cell(row=r0 + 1 + i, column=1).fill = PatternFill("solid", fgColor=SEV_FILL.get(f["severity"], "FFFFFF"))

    # ---------------------------------------------------------------- evidence
    rows = []
    for f in data["findings"]:
        for ev in f["evidence"]:
            rows.append([f["detector"], f["entity"], ts(ev["ts"]), ev["src"], ev.get("via", ""), request_text(ev),
                         result_text(ev), ev.get("user", ""), ev.get("ua", ""), f"{ev.get('file', '')}:{ev.get('line', '')}"])
    _sheet(wb, "Evidence", ["Detector", "Entity", "Time (UTC)", "Source", "Via proxy", "Request", "Result", "User",
                            "User agent", "File:line"], rows, [10, 20, 20, 18, 16, 70, 9, 28, 50, 24], banner)

    # ---------------------------------------------------------------- injection
    if data.get("injection") is not None:
        rows = [[d["severity"], d["name"], h["check"], h["severity"], h["title"], h["excerpt"], h["location"]]
                for d in data["injection"] for h in d["hits"]]
        _sheet(wb, "Prompt injection", ["Item severity", "Item", "Check", "Severity", "Finding", "Excerpt (inert)", "Location"],
               rows, [12, 34, 9, 10, 36, 80, 40], banner)

    # ---------------------------------------------------------------- inputs + detectors
    rows = [[f["name"], f.get("format_label", f["format"]), f["events"], f.get("records", 0), f.get("skipped", 0),
             ts(f.get("first")), ts(f.get("last")), "; ".join(f.get("warnings") or []), ", ".join(f.get("unmapped_columns") or [])]
            for f in m["files"]]
    _sheet(wb, "Inputs", ["File", "Read as", "Events", "Records", "Skipped", "First (UTC)", "Last (UTC)", "Warnings",
                          "Unmapped columns"], rows, [30, 30, 10, 10, 10, 20, 20, 60, 50], banner)
    _sheet(wb, "Detectors", ["ID", "Name", "Looks for", "From"],
           [[d["id"], d["name"], d["desc"], d["ref"]] for d in data["detectors"]], [10, 30, 80, 14], banner)

    wb.properties.title = "SPOOR agentic attack hunt report"
    wb.properties.creator = f"SPOOR {m['version']}"
    wb.properties.subject = tlp(data)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
