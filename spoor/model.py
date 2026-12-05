"""Normalized data model shared by parsers, detectors and reports."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(slots=True)
class Event:
    """One normalized log record.

    kind is one of: http (web/IIS/ADFS/EWS), signin (IdP sign-in logs),
    proxy (egress proxy / DNS), audit (directory or file audit events).
    """
    ts: datetime
    kind: str
    src: str = ""             # source IP (who did it)
    method: str = ""
    path: str = ""
    query: str = ""           # already secret-scrubbed by the parser
    status: int = 0
    ua: str = ""
    user: str = ""
    host: str = ""            # Host header / target app
    dest: str = ""            # egress destination domain (proxy/DNS)
    outcome: str = ""         # success | failure | ""
    target: str = ""          # audit target object (account/file name)
    operation: str = ""       # audit operation
    app: str = ""             # app / resource name for sign-ins
    is_service: bool = False  # non-human identity (service principal, svc acct)
    source_file: str = ""
    line_no: int = 0
    xff: str = ""             # forwarded-for chain as logged (X-Forwarded-For etc.)
    via: str = ""             # proxy / load balancer address when src was resolved from xff

    @property
    def failed(self) -> bool:
        if self.outcome:
            return self.outcome == "failure"
        return self.status >= 400


@dataclass
class Finding:
    detector: str           # e.g. UA001
    title: str
    severity: str           # critical/high/medium/low/info
    confidence: str         # high/medium/low
    entity: str             # usually a source IP, or a prefix / host
    summary: str
    evidence: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)   # MITRE ATT&CK IDs
    ref: str = ""           # which alert the behavior comes from
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    count: int = 0
    suppressed: bool = False
    related: list = field(default_factory=list)   # other entities involved

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        d["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        return d
