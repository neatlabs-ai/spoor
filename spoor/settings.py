"""One settings file for everything a user tunes.

spoor-settings.json (all keys optional):
{
  "sensitivity": "balanced",              // quiet | balanced | thorough
  "trusted_proxies": ["10.0.0.0/8"],      // your load balancers / CDN egress / reverse proxies
  "allowlist": {
    "ips": ["198.51.100.10"],             // your own scanners, pentest vendor
    "user_agent_contains": ["Qualys"],
    "users": ["svc-vulnscan@example.com"],
    "llm_allowed_sources": ["10.20.5.0/24"]
  },
  "field_map": {"src": "Client Address"}, // when a CSV/JSON column has an unusual name
  "thresholds": {"spray_users": 15}       // fine-tune any detector threshold
}

A plain allowlist file (the older format, keys at the top level) still works.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Optional

from .detectors import Allowlist, Config

PRESETS = {
    # multiply count-style thresholds; time windows stay the same
    "quiet": 1.6,      # fewer, stronger findings - good for very busy sites
    "balanced": 1.0,
    "thorough": 0.6,   # more leads - good for a focused incident review
}
PRESET_HELP = {
    "quiet": "Fewer, stronger findings. Use on very busy sites or shared NAT egress.",
    "balanced": "The default. Tuned for typical small and mid-size environments.",
    "thorough": "More leads, more noise. Use when you already suspect an incident.",
}
FIELD_NAMES = ("ts", "src", "method", "path", "query", "status", "ua", "user", "host", "dest",
               "outcome", "target", "operation", "app", "xff")


def config_for(sensitivity: str = "balanced", overrides: Optional[dict] = None) -> Config:
    factor = PRESETS.get((sensitivity or "balanced").lower(), 1.0)
    base = Config()
    scaled = {}
    for f in fields(Config):
        v = getattr(base, f.name)
        if isinstance(v, int) and not isinstance(v, bool) and f.name not in ("seq_window_s",):
            scaled[f.name] = max(2, round(v * factor))
    cfg = replace(base, **scaled)
    for k, v in (overrides or {}).items():
        if hasattr(cfg, k) and isinstance(v, (int, float)):
            setattr(cfg, k, type(getattr(cfg, k))(v))
    return cfg


@dataclass
class Settings:
    sensitivity: str = "balanced"
    trusted_proxies: list = field(default_factory=list)
    allow: Allowlist = field(default_factory=Allowlist)
    allow_raw: dict = field(default_factory=dict)
    field_map: dict = field(default_factory=dict)
    thresholds: dict = field(default_factory=dict)

    @property
    def config(self) -> Config:
        return config_for(self.sensitivity, self.thresholds)

    def summary(self) -> dict:
        a = self.allow_raw
        return {
            "sensitivity": self.sensitivity,
            "sensitivity_help": PRESET_HELP.get(self.sensitivity, ""),
            "trusted_proxies": len(self.trusted_proxies),
            "allowlisted": sum(len(a.get(k, [])) for k in ("ips", "user_agent_contains", "users", "llm_allowed_sources")),
            "field_map": dict(self.field_map),
            "thresholds": dict(self.thresholds),
        }


def _allow_from(d: dict) -> Allowlist:
    return Allowlist(nets=Allowlist._nets(d.get("ips")),
                     ua_contains=[s.lower() for s in d.get("user_agent_contains", []) if s],
                     users={u.lower() for u in d.get("users", [])},
                     llm_nets=Allowlist._nets(d.get("llm_allowed_sources")))


def from_dict(data: dict) -> Settings:
    allow_raw = data.get("allowlist") if isinstance(data.get("allowlist"), dict) else {
        k: data.get(k, []) for k in ("ips", "user_agent_contains", "users", "llm_allowed_sources")}
    sens = str(data.get("sensitivity", "balanced")).lower()
    return Settings(
        sensitivity=sens if sens in PRESETS else "balanced",
        trusted_proxies=[str(x) for x in data.get("trusted_proxies", []) if x],
        allow=_allow_from(allow_raw), allow_raw=allow_raw,
        field_map={k: str(v) for k, v in (data.get("field_map") or {}).items() if k in FIELD_NAMES and v},
        thresholds={k: v for k, v in (data.get("thresholds") or {}).items() if isinstance(v, (int, float))},
    )


def _strip_jsonc(text: str) -> str:
    """Allow // and /* */ comments and trailing commas (people copy the README example)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    import re as _re
    return _re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load(path: Optional[Path]) -> Settings:
    if not path:
        return Settings()
    raw = Path(path).read_text(encoding="utf-8-sig")
    try:
        data = json.loads(_strip_jsonc(raw))
    except ValueError as exc:
        raise ValueError(f"{Path(path).name} is not valid JSON ({exc}). Run 'spoor init' for a clean example.") from exc
    if not isinstance(data, dict):
        raise ValueError("settings file must be a JSON object")
    return from_dict(data)


def parse_kv(pairs: Optional[list[str]], strict: bool = False) -> dict:
    """'src=Client Address' -> {'src': 'Client Address'} for --map."""
    out = {}
    for p in pairs or []:
        p = p.strip()
        if not p:
            continue
        if "=" not in p:
            if strict:
                raise ValueError(f"'{p}' should look like field=Column (for example src=Client Address)")
            continue
        k, v = (x.strip() for x in p.split("=", 1))
        if k not in FIELD_NAMES:
            if strict:
                raise ValueError(f"'{k}' isn't a field SPOOR knows. Use one of: {', '.join(FIELD_NAMES)}")
            continue
        out[k] = v
    return out


EXAMPLE = {
    "sensitivity": "balanced",
    "trusted_proxies": ["10.0.0.0/8"],
    "allowlist": {
        "ips": ["198.51.100.10"],
        "user_agent_contains": ["our-approved-scanner"],
        "users": ["svc-vulnscan@example.com"],
        "llm_allowed_sources": ["10.20.5.0/24"],
    },
    "field_map": {},
    "thresholds": {},
}
