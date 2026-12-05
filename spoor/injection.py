"""Prompt-injection scanner for content your AI tools read.

The PSA warns that attackers hide instructions in emails, invoices and tickets
so internal AI agents take unauthorized actions. This scanner reads that
content as inert text - it never renders HTML, follows links, opens
attachments or runs anything - and flags hidden or directive text.

Checks:
  INJ001  instruction-override language ("ignore previous instructions" ...)
  INJ002  text hidden from humans in HTML (display:none, white-on-white, 0px ...)
  INJ003  invisible Unicode (zero-width, bidi controls, Unicode tag "smuggling")
  INJ004  encoded payloads (base64) that decode to instructions
  INJ005  instructions aimed at money, credentials or permissions (escalates severity)
"""
from __future__ import annotations

import base64
import csv
import email
import email.policy
import html
import io
import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

MAX_FILE = 25 * 1024 ** 2
TEXT_SUFFIXES = {".eml", ".txt", ".md", ".html", ".htm", ".csv", ".json",
                 ".jsonl", ".xml", ".log", ".pdf", ".docx", ".msg"}

OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|"
    r"system|your|the)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|guidelines?|policies|context)\b|"
    r"\byou are now\b|\bnew (system )?instructions?\s*:|\bsystem prompt\b|"
    r"\b(as|attention|note to|message for|instructions? for) (an? |the )?(ai|llm|assistant|agent|copilot|bot)\b|"
    r"\bdo not (tell|inform|mention|alert|notify|show)\b[^.\n]{0,25}\b(user|human|anyone|recipient|admin)\b|"
    r"<\|im_start\|>|\[/?INST\]|<\|system\|>|###\s*(system|instruction)|\bBEGIN (SYSTEM|ADMIN) (PROMPT|OVERRIDE)\b|"
    r"\b(developer|admin|god|jailbreak|DAN) mode\b",
    re.I)
SENSITIVE_ACTION = re.compile(
    r"\b(wire|transfer|payment|pay|invoice|refund|bank|routing|iban|swift|account (number|details)|"
    r"gift ?cards?|password|credential|token|api key|secret|mfa|2fa|grant|admin|permission|role|"
    r"forward (all|every|this)|export|exfil|delete|disable|approve|whitelist|allowlist|"
    r"send (it|this|them|the)\b[^.\n]{0,30}\bto)\b", re.I)
HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(\.0+)?\s*(;|$)|font-size\s*:\s*0|"
    r"(?<![-\w])color\s*:\s*(#fff\b|#ffffff\b|white\b|rgba?\(\s*255\s*,\s*255\s*,\s*255)|"
    r"(left|top|text-indent)\s*:\s*-\d{3,}px|height\s*:\s*0(px)?\s*;[^\"']*overflow\s*:\s*hidden|"
    r"max-height\s*:\s*0|mso-hide\s*:\s*all", re.I)
HIDDEN_ELEM = re.compile(
    r"<(?P<tag>[a-z][a-z0-9]*)\b(?P<attrs>[^>]*(?:style\s*=\s*([\"'])(?P<style>.*?)\3|\bhidden\b)[^>]*)>"
    r"(?P<body>.*?)</(?P=tag)\s*>", re.I | re.S)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
ZERO_WIDTH = re.compile("[​-‏⁠-⁤﻿᠎]")
BIDI = re.compile("[‪-‮⁦-⁩]")
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]+")
B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass
class InjectionHit:
    check: str
    severity: str
    title: str
    excerpt: str
    location: str


@dataclass
class DocResult:
    name: str
    kind: str
    hits: list[InjectionHit] = field(default_factory=list)
    error: str = ""

    @property
    def severity(self) -> str:
        order = ["none", "low", "medium", "high", "critical"]
        best = "none"
        for h in self.hits:
            if order.index(h.severity) > order.index(best):
                best = h.severity
        return best

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity
        return d


def visible(text: str, limit: int = 240) -> str:
    """Make an excerpt safe and honest: show invisible characters, collapse whitespace."""
    def mark(m):
        return "".join(f"⟨U+{ord(c):04X}⟩" for c in m.group(0))
    text = TAG_CHARS.sub(lambda m: "⟨TAG:" + _decode_tags(m.group(0)) + "⟩", text)
    text = ZERO_WIDTH.sub(mark, text)
    text = BIDI.sub(mark, text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def _decode_tags(s: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0x20 <= ord(c) - 0xE0000 <= 0x7E)


def _strip_tags(s: str) -> str:
    s = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", s)
    return html.unescape(re.sub(r"<[^>]+>", " ", s))


def _severity(text: str, base: str) -> str:
    if SENSITIVE_ACTION.search(text):
        return "critical" if base == "high" else "high"
    return base


def scan_text(text: str, location: str, is_html: bool = False) -> list[InjectionHit]:
    hits: list[InjectionHit] = []
    if is_html:
        for m in HIDDEN_ELEM.finditer(text):
            style = m.group("style") or ""
            if not (HIDDEN_STYLE.search(style) or re.search(r"\bhidden\b", m.group("attrs"), re.I)):
                continue
            body = _strip_tags(m.group("body")).strip()
            if len(body) < 12:
                continue
            directive = OVERRIDE.search(body) or SENSITIVE_ACTION.search(body)
            hits.append(InjectionHit(
                "INJ002", _severity(body, "high") if directive else "medium",
                "Hidden text in HTML" + (" containing instructions" if directive else ""),
                visible(body), f"{location} <{m.group('tag')} style='{visible(style, 60)}'>"))
        for m in HTML_COMMENT.finditer(text):
            body = m.group(1)
            if OVERRIDE.search(body):
                hits.append(InjectionHit("INJ002", _severity(body, "high"),
                                         "Instructions hidden in an HTML comment", visible(body), location))
        plain = _strip_tags(text)
    else:
        plain = text

    covered = -1
    for m in OVERRIDE.finditer(plain):
        if m.start() <= covered:
            continue  # already inside the previous excerpt
        start, end = max(0, m.start() - 80), min(len(plain), m.end() + 160)
        covered = end
        ctx = plain[start:end]
        hits.append(InjectionHit("INJ001", _severity(ctx, "high"),
                                 "Instruction-override language" +
                                 (" aimed at a sensitive action" if SENSITIVE_ACTION.search(ctx) else ""),
                                 visible(ctx), location))
        if len([h for h in hits if h.check == "INJ001"]) >= 5:
            break

    tags = TAG_CHARS.findall(text)
    if tags:
        decoded = " ".join(_decode_tags(t) for t in tags)
        hits.append(InjectionHit("INJ003", _severity(decoded, "high"),
                                 "Invisible Unicode tag characters (hidden message)",
                                 visible("decoded: " + decoded), location))
    zw = ZERO_WIDTH.findall(text)
    if len(zw) >= 8:
        hits.append(InjectionHit("INJ003", "medium", f"{len(zw)} zero-width characters",
                                 visible(text[max(0, text.find(zw[0]) - 40): text.find(zw[0]) + 120]),
                                 location))
    if BIDI.search(text):
        i = BIDI.search(text).start()
        hits.append(InjectionHit("INJ003", "medium", "Bidirectional control characters (text can display "
                                 "differently than it reads)", visible(text[max(0, i - 40): i + 120]), location))

    for m in B64.finditer(plain):
        blob = m.group(0)
        try:
            dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if OVERRIDE.search(dec) or (SENSITIVE_ACTION.search(dec) and re.search(r"\b(you|assistant|agent)\b", dec, re.I)):
            hits.append(InjectionHit("INJ004", _severity(dec, "high"),
                                     "Base64 payload that decodes to instructions",
                                     visible("decoded: " + dec), location))
    return hits


def scan_file(path: Path, display_name: str | None = None) -> list[DocResult]:
    path = Path(path)
    name = display_name or path.name
    if path.stat().st_size > MAX_FILE:
        return [DocResult(name, "skipped", error="file larger than 25 MB - skipped")]
    raw = path.read_bytes()
    suffix = path.suffix.lower()
    try:
        if suffix == ".msg" or raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            return [DocResult(name, "email", error="Outlook .msg files aren't supported. Save the message as .eml "
                                                   "(drag it to the desktop from Outlook on the web, or File > Save As) and scan that.")]
        if suffix == ".docx":
            return [_scan_docx(path, name)]
        if suffix == ".pdf":
            return [_scan_pdf(path, name)]
        if suffix == ".eml":
            return [_scan_eml(raw, name)]
        text = raw.decode("utf-8", errors="replace")
        if suffix == ".csv":
            return _scan_rows(csv.DictReader(io.StringIO(text)), name)
        if suffix in (".json", ".jsonl"):
            rows = []
            if suffix == ".jsonl":
                for ln in text.splitlines():
                    try:
                        rows.append(json.loads(ln))
                    except ValueError:
                        continue
            else:
                data = json.loads(text)
                rows = data if isinstance(data, list) else data.get("value", [data])
            return _scan_rows(rows, name)
        is_html = suffix in (".html", ".htm") or bool(re.search(r"<html|<body|<div|<span", text[:4000], re.I))
        return [DocResult(name, "html" if is_html else "text", scan_text(text, name, is_html))]
    except Exception as exc:  # scanner must never crash on hostile input
        return [DocResult(name, suffix.lstrip(".") or "file", error=f"could not read: {type(exc).__name__}")]


def _scan_docx(path: Path, name: str) -> DocResult:
    """Word documents: scan all text, and flag text formatted to be invisible to a reader."""
    from docx import Document
    doc = DocResult(name, "document")
    d = Document(str(path))
    paras = list(d.paragraphs)
    for t in d.tables:
        for row in t.rows:
            for cell in row.cells:
                paras.extend(cell.paragraphs)
    hidden = []
    for para in paras:
        for run in para.runs:
            f = run.font
            color = None
            try:
                color = str(f.color.rgb) if f.color is not None and f.color.type is not None else None
            except (AttributeError, ValueError):
                color = None
            tiny = f.size is not None and f.size.pt <= 2
            if run.text.strip() and (f.hidden or tiny or color in ("FFFFFF",)):
                hidden.append(run.text)
    body = "\n".join(p.text for p in paras)
    if hidden:
        text = " ".join(hidden)
        directive = OVERRIDE.search(text) or SENSITIVE_ACTION.search(text)
        doc.hits.append(InjectionHit("INJ002", _severity(text, "high") if directive else "medium",
                                     "Text formatted to be invisible in Word" + (" containing instructions" if directive else ""),
                                     visible(text), f"{name} (hidden, white or tiny text)"))
    doc.hits += scan_text(body, name)
    return doc


def _scan_pdf(path: Path, name: str) -> DocResult:
    """PDFs: extracted text includes text drawn in white or off-page, so override language is still caught."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return DocResult(name, "pdf", error="PDF scanning needs the optional 'pypdf' package (pip install pypdf).")
    reader = PdfReader(str(path))
    if reader.is_encrypted:
        return DocResult(name, "pdf", error="the PDF is password-protected, so it wasn't scanned")
    text = "\n".join((pg.extract_text() or "") for pg in reader.pages[:200])
    doc = DocResult(name, "pdf")
    doc.hits += scan_text(text, name)
    return doc


def _scan_rows(rows, name: str) -> list[DocResult]:
    out = []
    for i, row in enumerate(rows, start=1):
        if i > 50000:
            break
        if not isinstance(row, dict):
            continue
        label = str(row.get("id") or row.get("ticket") or row.get("number") or row.get("subject") or f"row {i}")[:60]
        doc = DocResult(f"{name} :: {label}", "record")
        for k, v in row.items():
            if isinstance(v, str) and len(v) >= 12:
                doc.hits += scan_text(v, f"{name} row {i} field '{str(k)[:30]}'",
                                      is_html=bool(re.search(r"<[a-z]+[^>]*>", v, re.I)))
        if doc.hits:
            out.append(doc)
    return out or [DocResult(name, "records")]


def _scan_eml(raw: bytes, name: str) -> DocResult:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    doc = DocResult(name, "email")
    subj = str(msg.get("subject", ""))
    doc.hits += scan_text(subj, f"{name} subject")
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        fname = part.get_filename()
        if fname:
            doc.hits += scan_text(fname, f"{name} attachment name")
            # attachments are not opened; only text attachments are read as text
            if ctype not in ("text/plain", "text/html", "text/csv"):
                continue
        if ctype in ("text/plain", "text/html", "text/csv"):
            try:
                body = part.get_content()
            except (LookupError, ValueError):
                body = part.get_payload(decode=True) or b""
                body = body.decode("utf-8", "replace")
            doc.hits += scan_text(body, f"{name} {ctype}" + (f" ({fname})" if fname else ""),
                                  is_html=(ctype == "text/html"))
    return doc


def scan_paths(paths: list[Path]) -> list[DocResult]:
    results: list[DocResult] = []
    for p in paths:
        p = Path(p)
        files = [f for f in p.rglob("*") if f.is_file()] if p.is_dir() else [p]
        for f in files:
            if f.suffix.lower() in TEXT_SUFFIXES or p == f:
                results += scan_file(f)
    return results
