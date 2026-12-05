"""Indicator handling: load bundled + user IOC sets, import from alert text.

Design rules (safety):
- SPOOR never downloads indicators. You save the alert (PSA/FLASH page or
  PDF) yourself and import it, so you always know what you loaded and from where.
- Private, loopback, reserved and documentation ranges are dropped on import
  so a typo or example address can't flag your own network.
- Every imported set records the source file's SHA-256 and import time, and
  carries the FBI's own caveat: cloud IPs get reassigned - corroborate before
  blocking. SPOOR only reports matches; it never blocks anything.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Optional

CAVEAT = ("Historical indicators. Cloud and proxy IPs get reassigned; corroborate a "
          "match with other evidence before blocking (FBI guidance).")


def user_data_dir() -> Path:
    base = os.environ.get("SPOOR_HOME")
    if base:
        p = Path(base)
    elif os.name == "nt":
        p = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SPOOR"
    else:
        p = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "spoor"
    return p


def user_ioc_dir() -> Path:
    return user_data_dir() / "iocs"


@dataclass
class IocSet:
    name: str
    source: str
    ips: dict[str, str] = field(default_factory=dict)        # ip -> context
    nets: list[tuple[ipaddress._BaseNetwork, str]] = field(default_factory=list)
    domains: dict[str, str] = field(default_factory=dict)    # domain -> context
    caveat: str = CAVEAT
    meta: dict = field(default_factory=dict)


class IocIndex:
    def __init__(self, sets: list[IocSet]):
        self.sets = sets
        self._ips: dict[str, tuple[str, str]] = {}
        self._nets: list[tuple[ipaddress._BaseNetwork, str, str]] = []
        self._domains: dict[str, tuple[str, str]] = {}
        for s in sets:
            for ip, ctx in s.ips.items():
                self._ips.setdefault(ip, (s.name, ctx))
            for net, ctx in s.nets:
                self._nets.append((net, s.name, ctx))
            for d, ctx in s.domains.items():
                self._domains.setdefault(d.lower(), (s.name, ctx))

    @property
    def size(self) -> int:
        return len(self._ips) + len(self._nets) + len(self._domains)

    def match_ip(self, value: str) -> Optional[tuple[str, str]]:
        if not value:
            return None
        hit = self._ips.get(value)
        if hit:
            return hit
        if self._nets:
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                return None
            for net, name, ctx in self._nets:
                if ip.version == net.version and ip in net:
                    return name, ctx
        return None

    def match_domain(self, value: str) -> Optional[tuple[str, str]]:
        if not value:
            return None
        d = value.lower().strip(".")
        while d:
            hit = self._domains.get(d)
            if hit:
                return hit
            if "." not in d:
                break
            d = d.split(".", 1)[1]
        return None


def _load_json_set(data: dict, fallback_name: str) -> IocSet:
    s = IocSet(name=data.get("name", fallback_name), source=data.get("source", ""),
               caveat=data.get("caveat", CAVEAT), meta=data.get("meta", {}))
    for item in data.get("ips", []):
        value, ctx = (item, "") if isinstance(item, str) else (item.get("value", ""), item.get("context", ""))
        try:
            if "/" in value:
                s.nets.append((ipaddress.ip_network(value, strict=False), ctx))
            else:
                s.ips[str(ipaddress.ip_address(value))] = ctx
        except ValueError:
            continue
    for item in data.get("domains", []):
        value, ctx = (item, "") if isinstance(item, str) else (item.get("value", ""), item.get("context", ""))
        if value:
            s.domains[refang(value).lower().strip(".")] = ctx
    return s


def load_bundled(name: str) -> dict:
    with resources.files("spoor.data").joinpath(name).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_index(extra_files: Optional[list[Path]] = None, include_user: bool = True) -> IocIndex:
    sets = [_load_json_set(load_bundled("iocs_bundled.json"), "bundled")]
    paths: list[Path] = []
    if include_user and user_ioc_dir().is_dir():
        paths.extend(sorted(user_ioc_dir().glob("*.json")))
    paths.extend(Path(p) for p in (extra_files or []))
    for p in paths:
        try:
            sets.append(_load_json_set(json.loads(Path(p).read_text(encoding="utf-8")), Path(p).stem))
        except (OSError, ValueError):
            continue
    return IocIndex(sets)


def llm_endpoints() -> dict:
    return load_bundled("llm_endpoints.json")


# ---------------------------------------------------------------- import
_REFANG = [(re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
           (re.compile(r"hxxp", re.I), "http"), (re.compile(r"\[:\]"), ":")]
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
_DEFANGED_DOMAIN = re.compile(r"\b[a-z0-9][a-z0-9\-\.]*(?:\[\.\]|\(\.\)|\{\.\})[a-z]{2,24}\b", re.I)


def refang(text: str) -> str:
    for rx, rep in _REFANG:
        text = rx.sub(rep, text)
    return text


def _public(value: str) -> bool:
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            return net.is_global and net.prefixlen >= 16
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _read_source(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        try:
            from pypdf import PdfReader  # optional dependency
        except ImportError as exc:
            raise RuntimeError(
                "PDF import needs the optional 'pypdf' package (pip install pypdf), "
                "or open the PDF, select all, and save the text as a .txt file.") from exc
        reader = PdfReader(str(path))
        return "\n".join((page.extract_text() or "") for page in reader.pages)
    text = path.read_text(encoding="utf-8", errors="replace")
    if suffix in (".html", ".htm"):
        text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
        text = re.sub(r"<[^>]+>", " ", text)
        import html as _html
        text = _html.unescape(text)
    return text


def extract_iocs(text: str, keep_private: bool = False) -> dict:
    """Pull IPs/CIDRs and defanged domains out of alert text."""
    ips: dict[str, str] = {}
    skipped: list[str] = []
    domains: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = refang(raw_line)
        for m in _IPV4.finditer(line):
            value = m.group(0)
            try:
                if "/" in value:
                    ipaddress.ip_network(value, strict=False)
                else:
                    ipaddress.ip_address(value)
            except ValueError:
                continue
            if not keep_private and not _public(value):
                skipped.append(value)
                continue
            ips.setdefault(value, raw_line.strip()[:160])
        # Only take domains the alert itself defanged - avoids sweeping up
        # every vendor/reference URL in the document.
        for m in _DEFANGED_DOMAIN.finditer(raw_line):
            d = refang(m.group(0)).lower().strip(".")
            if d.count(".") >= 1 and not d.endswith((".gov", ".mil")):
                domains.setdefault(d, raw_line.strip()[:160])
    return {"ips": ips, "domains": domains, "skipped_non_public": sorted(set(skipped))}


def import_alert(path: Path, name: Optional[str] = None, keep_private: bool = False,
                 out_dir: Optional[Path] = None) -> tuple[Path, dict]:
    path = Path(path)
    raw = path.read_bytes()
    text = _read_source(path)
    found = extract_iocs(text, keep_private=keep_private)
    set_name = re.sub(r"[^A-Za-z0-9_\-]+", "-", name or path.stem).strip("-")[:60] or "imported"
    doc = {
        "name": set_name,
        "source": path.name,
        "caveat": CAVEAT,
        "meta": {
            "imported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "ip_count": len(found["ips"]),
            "domain_count": len(found["domains"]),
            "skipped_non_public": found["skipped_non_public"],
        },
        "ips": [{"value": k, "context": v} for k, v in sorted(found["ips"].items())],
        "domains": [{"value": k, "context": v} for k, v in sorted(found["domains"].items())],
    }
    out_dir = Path(out_dir) if out_dir else user_ioc_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{set_name}.json"
    out.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return out, doc


def set_from_file(path: Path, display_name: Optional[str] = None) -> IocSet:
    """Load a SPOOR indicator JSON, or extract indicators from a saved alert.

    Used by the web UI so a user can simply drop the PSA/FLASH they saved.
    Nothing is written to disk.
    """
    path = Path(path)
    name = display_name or path.name
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and ("ips" in data or "domains" in data):
                return _load_json_set(data, Path(name).stem)
        except (OSError, ValueError):
            pass
    found = extract_iocs(_read_source(path))
    return _load_json_set({
        "name": Path(name).stem, "source": name, "caveat": CAVEAT,
        "ips": [{"value": k, "context": v} for k, v in found["ips"].items()],
        "domains": [{"value": k, "context": v} for k, v in found["domains"].items()],
    }, Path(name).stem)
