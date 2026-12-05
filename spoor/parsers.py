"""Log parsers. Auto-detects format and yields normalized Events.

Supported:
  - Apache / Nginx combined & common access logs
  - IIS W3C extended logs (also covers ADFS, Exchange EWS/OWA, autodiscover)
  - Microsoft Entra ID sign-in logs (JSON export or CSV export)
  - Generic JSON / JSON-lines / CSV (web, proxy, DNS, audit) via field aliases
  - Any of the above gzip-compressed (.gz)

Safety: files are read as text only, nothing is executed or deserialized
beyond plain JSON/CSV. Lines and decompressed size are capped, and every
query string is secret-scrubbed before it is stored.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Iterable, Iterator, Optional
from urllib.parse import unquote_plus, urlsplit

from .model import Event
from .privacy import scrub_query

MAX_LINE = 64 * 1024                  # longer lines are truncated
MAX_DECOMPRESSED = 2 * 1024 ** 3      # 2 GB ceiling for .gz (zip-bomb guard)
MAX_JSON_FILE = 512 * 1024 ** 2       # whole-file JSON arrays above this are refused
csv.field_size_limit(MAX_LINE)


class ParseError(Exception):
    pass


# ----------------------------------------------------------------- timestamps
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_CLF = re.compile(r"(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?")


def parse_ts(value) -> Optional[datetime]:
    """Parse the timestamp shapes found in common security logs. Returns UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e17:      # nanoseconds (Cloudflare EdgeStartTimestamp)
            v /= 1e9
        elif v > 1e14:    # microseconds
            v /= 1e6
        elif v > 1e11:    # milliseconds
            v /= 1000.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip().strip("[]")
    if s.replace(".", "", 1).isdigit():
        return parse_ts(float(s))
    m = _CLF.match(s)
    if m:
        d, mon, y, hh, mm, ss, off = m.groups()
        dt = datetime(int(y), _MONTHS.get(mon[:3].title(), 1), int(d), int(hh), int(mm), int(ss))
        if off:
            sign = 1 if off[0] == "+" else -1
            delta = timedelta(hours=int(off[1:3]), minutes=int(off[3:5]))
            dt = dt - sign * delta
        return dt.replace(tzinfo=timezone.utc)
    iso = s.replace("Z", "+00:00")
    if " " in iso and "T" not in iso and re.match(r"\d{4}-\d{2}-\d{2} ", iso):
        iso = iso.replace(" ", "T", 1)
    # trim fractional seconds beyond microseconds (Entra uses 7 digits)
    iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
    try:
        dt = datetime.fromisoformat(iso)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y, %I:%M %p", "%m/%d/%Y %I:%M %p",
                "%m/%d/%Y, %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y, %H:%M:%S", "%d/%m/%Y %H:%M:%S",
                "%Y/%m/%d %H:%M:%S", "%b %d %Y %H:%M:%S", "%d-%b-%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S %Z"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


# --------------------------------------------------------------- field aliases
ALIASES = {
    "ts": ["createddatetime", "timestamp", "time", "@timestamp", "date (utc)", "date",
           "datetime", "eventtime", "event_time", "time_generated", "timegenerated",
           "ts", "_time", "creationtime", "creationdate", "activitydatetime", "date_time",
           "published", "edgestarttimestamp", "properties.timestamp", "eventtimestamp",
           "request_time", "start_time"],
    "src": ["ipaddress", "ip address", "client_ip", "clientip", "src_ip", "srcip", "src",
            "source_ip", "sourceip", "c-ip", "remote_addr", "remoteaddr", "callerip",
            "ip", "client.ip", "source.ip", "remote_ip", "client_address", "client.ipaddress",
            "properties.clientip", "properties.clientip_s", "clientipaddress", "client_ip_address",
            "actorip", "actoripaddress", "sourceipaddress", "c_ip", "remoteip", "httprequest.remoteip"],
    "method": ["method", "http_method", "cs-method", "request_method", "verb", "clientrequestmethod",
               "properties.httpmethod", "httprequest.requestmethod", "request.method"],
    "path": ["path", "uri", "url_path", "cs-uri-stem", "request_path", "uri_path", "url",
             "clientrequesturi", "clientrequestpath", "properties.requesturi", "properties.requesturi_s",
             "httprequest.requesturl", "request.uri", "request.url", "requesturi"],
    "query": ["query", "cs-uri-query", "query_string", "querystring", "uri_query"],
    "status": ["status", "status_code", "sc-status", "http_status", "response_code",
               "statuscode", "response", "edgeresponsestatus", "originresponsestatus",
               "properties.httpstatuscode", "properties.httpstatus", "httprequest.status",
               "response.status", "elb_status_code"],
    "ua": ["useragent", "user agent", "user_agent", "cs(user-agent)", "http_user_agent",
           "agent", "ua", "user-agent", "useragentstring", "clientrequestuseragent",
           "properties.useragent", "properties.useragent_s", "client.useragent.rawuseragent",
           "httprequest.useragent", "request.headers.user-agent", "extendedproperties.useragent"],
    "user": ["userprincipalname", "user principal name", "username", "user", "cs-username",
             "upn", "account", "user_name", "actor", "initiatedby.user.userprincipalname",
             "serviceprincipalname", "service principal name", "actor.alternateid", "userid",
             "userids", "user id", "useridentity.username", "login", "email", "initiated_by",
             "initiatedby", "caller", "actor_upn"],
    "host": ["host", "cs-host", "hostname", "http_host", "site", "server_name", "vhost",
             "clientrequesthost", "properties.host", "properties.hostname", "request.host"],
    "dest": ["dest", "destination", "dest_host", "destinationhost", "domain", "query_name",
             "qname", "dns_query", "requested_domain", "fqdn", "url_domain", "server"],
    "outcome": ["result", "outcome", "resulttype", "status.errorcode", "sign-in error code",
                "errorcode", "error_code", "conditionalaccessstatus", "outcome.result",
                "resultstatus", "result status"],
    "target": ["target", "targetname", "object", "objectname", "target_name", "file",
               "filename", "file_name", "resource", "targetresources.0.userprincipalname",
               "targetresources.0.displayname"],
    "operation": ["operation", "operationname", "activity", "activitydisplayname",
                  "action", "event", "eventname", "event_type", "operations", "eventtype"],
    "app": ["appdisplayname", "application", "app", "resourcedisplayname", "client_app",
            "workload", "target.0.displayname"],
    "xff": ["x-forwarded-for", "x_forwarded_for", "xforwardedfor", "http_x_forwarded_for", "xff",
            "forwarded_for", "forwarded-for", "cs(x-forwarded-for)", "cf-connecting-ip",
            "cf_connecting_ip", "true-client-ip", "true_client_ip", "x-real-ip", "x_real_ip",
            "properties.clientip_xff", "request.headers.x-forwarded-for", "headers.x-forwarded-for",
            "clientrequestheaders.x-forwarded-for"],
}
ALIAS_KEYS = {k for v in ALIASES.values() for k in v}


def _flatten(obj, prefix="", out=None) -> dict:
    out = {} if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{prefix}{k}.".lower() if prefix else f"{k}.".lower(), out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:5]):
            _flatten(v, f"{prefix}{i}.", out)
    else:
        out[prefix[:-1].lower()] = obj
    return out


def _pick(rec: dict, field: str, overrides: Optional[dict] = None):
    if overrides and field in overrides:
        v = rec.get(overrides[field])
        if v not in (None, ""):
            return v
    for k in ALIASES[field]:
        v = rec.get(k)
        if v not in (None, ""):
            return v
    return None


_FAIL_WORDS = re.compile(r"fail|den(y|ied)|invalid|error|blocked|locked|reject", re.I)
_NEUTRAL_WORDS = re.compile(r"^(interrupted|challenge|skipped|unknown|pending|mfa|partially.*)$", re.I)
# Entra codes that mean "stopped for MFA / consent / device prompt", not a bad password.
# Counting these as failures would make every MFA prompt look like a spray.
ENTRA_INTERRUPTS = {"50072", "50074", "50076", "50079", "50097", "50125", "50129", "50140", "50158",
                    "50199", "52004", "65001", "81010", "81012", "16000", "16001", "16003", "530032"}


def _outcome(raw, status: int) -> str:
    if raw is None or raw == "":
        if status:
            return "failure" if status >= 400 else "success"
        return ""
    s = str(raw).strip()
    if s.lower() in ("0", "success", "succeeded", "ok", "allow", "allowed", "true", "passed"):
        return "success"
    if s in ENTRA_INTERRUPTS or _NEUTRAL_WORDS.match(s):
        return ""            # interrupted (MFA, consent, device check) - neither success nor failure
    if s.isdigit():
        return "failure"  # Entra error code, e.g. 50126
    return "failure" if _FAIL_WORDS.search(s) else "success"


_SVC_HINT = re.compile(r"(^svc[-_.]|[-_.]svc$|service|^sa[-_]|daemon|robot|bot[-_]|"
                       r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$)", re.I)


def _split_url(path: str, query: str) -> tuple[str, str, str]:
    host = ""
    if path.startswith(("http://", "https://")):
        parts = urlsplit(path)
        host, path, query = parts.hostname or "", parts.path, query or parts.query
    elif "?" in path and not query:
        path, query = path.split("?", 1)
    return host, path, query


_SIGNIN_OPS = re.compile(r"^(userloggedin|userloginfailed|user\.session\.start|user\.authentication\.|"
                        r"policy\.evaluate_sign_on|signin|sign-in|logon|login)", re.I)


def _record_to_event(rec: dict, source: str, line_no: int, overrides: Optional[dict] = None) -> Optional[Event]:
    # Microsoft 365 Unified Audit Log exports keep the useful fields in a JSON column
    for k in ("AuditData", "auditdata", "Audit Data"):
        raw = rec.get(k)
        if isinstance(raw, str) and raw.startswith("{"):
            try:
                inner = json.loads(raw)
                if isinstance(inner, dict):
                    rec = {**{kk: vv for kk, vv in rec.items() if kk != k}, **inner}
            except ValueError:
                pass
            break
    flat = _flatten(rec)
    pick = lambda f: _pick(flat, f, overrides)  # noqa: E731
    ts = parse_ts(pick("ts"))
    if ts is None:
        return None
    path = str(pick("path") or "")
    query = str(pick("query") or "")
    host_from_url, path, query = _split_url(path, query)
    try:
        status = int(str(pick("status") or 0).split()[0])
    except ValueError:
        status = 0
    user = str(pick("user") or "")
    dest = str(pick("dest") or "")
    target = str(pick("target") or "")
    operation = str(pick("operation") or "")
    app = str(pick("app") or "")
    is_signin = any(k in flat for k in ("userprincipalname", "user principal name",
                                         "status.errorcode", "sign-in error code",
                                         "serviceprincipalname", "service principal name",
                                         "conditionalaccessstatus")) or bool(_SIGNIN_OPS.match(operation))
    outcome_probe = pick("outcome")
    if not is_signin and user and outcome_probe not in (None, "") and not path and not dest and not target \
            and (not operation or _SIGNIN_OPS.match(operation)):
        is_signin = True   # e.g. a SIEM export of AD FS / VPN / app logins: time, ip, user, result
    if is_signin:
        kind = "signin"
        if operation.lower() == "userloginfailed":
            flat.setdefault("outcome", "failure")
    elif path or host_from_url:
        kind = "http"
        if host_from_url and not dest:
            dest = host_from_url
    elif dest and not target:
        kind = "proxy"          # proxy/DNS logs often carry an "action" column too
    elif operation or target:
        kind = "audit"
    else:
        kind = "audit" if user else "http"
    is_service = bool(flat.get("serviceprincipalname") or flat.get("service principal name")
                      or flat.get("serviceprincipalid")) or bool(user and _SVC_HINT.search(user))
    outcome_raw = pick("outcome")
    if outcome_raw is None and kind == "signin" and operation.lower() == "userloginfailed":
        outcome_raw = "failure"
    return Event(
        ts=ts, kind=kind,
        src=_clean_ip(str(pick("src") or "")),
        method=str(pick("method") or "").upper(),
        path=path[:2048], query=scrub_query(query)[:2048], status=status,
        ua=str(pick("ua") or "")[:1024], user=user[:320],
        host=str(pick("host") or host_from_url or "")[:255],
        dest=dest.lower().strip(".")[:255],
        outcome=_outcome(outcome_raw, status) if (is_signin or kind == "http") else _outcome(outcome_raw, 0),
        target=target[:512], operation=operation[:128], app=app[:128],
        is_service=is_service, source_file=source, line_no=line_no,
        xff=str(pick("xff") or "")[:512],
    )


def _clean_ip(v: str) -> str:
    """Strip ports and brackets: '203.0.113.5:443' -> '203.0.113.5', '[2001:db8::1]:443' -> '2001:db8::1'."""
    v = v.strip().strip('"')
    if v.startswith("["):
        return v[1:v.find("]")] if "]" in v else v
    if v.count(":") == 1:
        return v.split(":", 1)[0]
    return v


# ------------------------------------------------------------- line formats
_COMBINED = re.compile(
    r'^(?P<src>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]{3,10}) (?P<url>\S+)(?: [^"]*)?" (?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?(?P<rest>.*)$')
_TRAIL = re.compile(r'"([^"]*)"|(\S+)')
_IPLIST = re.compile(r"^\s*[0-9a-fA-F.:\[\]]+(\s*,\s*[0-9a-fA-F.:\[\]]+)*\s*$")


class Stats:
    """Per-file parse bookkeeping for the diagnostics panel."""

    def __init__(self):
        self.lines = 0
        self.skipped = 0
        self.keys: dict[str, int] = {}

    def see_keys(self, rec: dict):
        if len(self.keys) < 400 and self.lines <= 500:
            for k in _flatten(rec):
                self.keys[k] = self.keys.get(k, 0) + 1


def _parse_combined(lines, source: str, st: Stats) -> Iterator[Event]:
    for n, line in lines:
        st.lines += 1
        m = _COMBINED.match(line)
        ts = parse_ts(m.group("ts")) if m else None
        if not m or ts is None:
            st.skipped += 1
            continue
        host, path, query = _split_url(m.group("url"), "")
        status = int(m.group("status"))
        user = m.group("user")
        xff, vhost = "", ""
        # nginx "main" appends "$http_x_forwarded_for"; vhost formats append the Host
        for q, bare in _TRAIL.findall(m.group("rest") or ""):
            val = q or bare
            if not val or val == "-":
                continue
            if _IPLIST.match(val) and any(c.isdigit() for c in val):
                xff = xff or val
            elif not vhost and "." in val and " " not in val:
                vhost = val
        yield Event(ts=ts, kind="http", src=m.group("src"), method=m.group("method"),
                    path=path[:2048], query=scrub_query(query)[:2048], status=status,
                    ua=(m.group("ua") or "")[:1024], user="" if user == "-" else user,
                    host=host or vhost, outcome="failure" if status >= 400 else "success",
                    source_file=source, line_no=n, xff=xff[:512])


def _parse_w3c(lines, source: str, st: Stats) -> Iterator[Event]:
    fields: list[str] = []
    for n, line in lines:
        if line.startswith("#"):
            if line.lower().startswith("#fields:"):
                fields = [f.lower() for f in line.split()[1:]]
            continue
        st.lines += 1
        parts = line.split()
        if not fields or len(parts) != len(fields):
            st.skipped += 1
            continue
        row = {f: ("" if v == "-" else v) for f, v in zip(fields, parts)}
        ts = parse_ts(f"{row.get('date', '')}T{row.get('time', '')}Z") if "date" in row else None
        if ts is None:
            st.skipped += 1
            continue
        try:
            status = int(row.get("sc-status") or 0)
        except ValueError:
            status = 0
        ua = unquote_plus(row.get("cs(user-agent)", ""))
        xff = row.get("x-forwarded-for") or row.get("cs(x-forwarded-for)") or row.get("x-forwarded-for-ip") or ""
        yield Event(ts=ts, kind="http", src=_clean_ip(row.get("c-ip", "")),
                    method=row.get("cs-method", "").upper(),
                    path=row.get("cs-uri-stem", "")[:2048],
                    query=scrub_query(row.get("cs-uri-query", ""))[:2048],
                    status=status, ua=ua[:1024], user=unquote_plus(row.get("cs-username", "")),
                    host=row.get("cs-host", "") or row.get("s-sitename", ""),
                    outcome="failure" if status >= 400 else "success",
                    source_file=source, line_no=n, xff=unquote_plus(xff)[:512])


# AWS Application Load Balancer access logs
_ALB = re.compile(
    r'^(?P<type>https?|h2|grpcs?|wss?) (?P<ts>\S+) (?P<elb>\S+) (?P<client>\S+) (?P<target>\S+) '
    r'\S+ \S+ \S+ (?P<elb_status>\S+) (?P<target_status>\S+) \S+ \S+ '
    r'"(?P<method>\S+) (?P<url>\S+) [^"]*" "(?P<ua>[^"]*)"')


def _parse_alb(lines, source: str, st: Stats) -> Iterator[Event]:
    for n, line in lines:
        st.lines += 1
        m = _ALB.match(line)
        ts = parse_ts(m.group("ts")) if m else None
        if not m or ts is None:
            st.skipped += 1
            continue
        host, path, query = _split_url(m.group("url"), "")
        try:
            status = int(m.group("elb_status"))
        except ValueError:
            status = 0
        yield Event(ts=ts, kind="http", src=_clean_ip(m.group("client")), method=m.group("method").upper(),
                    path=path[:2048], query=scrub_query(query)[:2048], status=status,
                    ua=m.group("ua")[:1024], host=host, outcome="failure" if status >= 400 else "success",
                    source_file=source, line_no=n)


def _parse_csv(text_io, source: str, st: Stats, overrides) -> Iterator[Event]:
    import itertools
    head = text_io.read(8192)
    head += text_io.readline()          # finish the partial last line, then keep streaming
    first = head.splitlines()[0] if head else ""
    delim = max(",;\t|", key=first.count) if first else ","
    if first.count(delim) == 0:
        delim = ","
    lines = itertools.chain(io.StringIO(head), text_io)
    reader = csv.DictReader(lines, delimiter=delim)
    if not reader.fieldnames:
        return
    for n, row in enumerate(reader, start=2):
        st.lines += 1
        rec = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
        st.see_keys(rec)
        ev = _record_to_event(rec, source, n, overrides)
        if ev:
            yield ev
        else:
            st.skipped += 1


def _parse_json_records(records, source: str, st: Stats, overrides) -> Iterator[Event]:
    for n, rec in records:
        st.lines += 1
        if isinstance(rec, dict):
            st.see_keys(rec)
            ev = _record_to_event(rec, source, n, overrides)
            if ev:
                yield ev
                continue
        st.skipped += 1


# ----------------------------------------------------------------- entry point
def _sniff_encoding(head: bytes) -> str:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    sample = head[:2000]
    if sample and sample.count(b"\x00") > len(sample) // 4:   # UTF-16 without a BOM
        return "utf-16-le" if sample[1:2] == b"\x00" else "utf-16-be"
    return "utf-8"


def _raw(path: Path):
    if path.suffix.lower() == ".gz":
        try:
            fh = gzip.open(path, "rb")
            fh.peek(1)
        except (OSError, EOFError) as exc:
            raise ParseError("not a valid .gz file (it may be a different archive type or damaged)") from exc
        return io.BufferedReader(_CappedReader(fh, MAX_DECOMPRESSED))
    return open(path, "rb")


def _open_text(path: Path):
    with _raw(path) as fh:
        head = fh.read(4096)
    return io.TextIOWrapper(_raw(path), encoding=_sniff_encoding(head), errors="replace", newline="")


class _CappedReader(io.RawIOBase):
    def __init__(self, inner, cap):
        self.inner, self.cap, self.read_bytes = inner, cap, 0

    def readable(self):
        return True

    def readinto(self, b):
        data = self.inner.read(len(b))
        self.read_bytes += len(data)
        if self.read_bytes > self.cap:
            raise ParseError("decompressed size exceeds safety cap")
        b[:len(data)] = data
        return len(data)


def _lines(fh) -> Iterator[tuple[int, str]]:
    for n, line in enumerate(fh, start=1):
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE]
        line = line.rstrip("\r\n")
        if line:
            yield n, line


FORMAT_LABELS = {
    "combined": "Apache / Nginx access log", "w3c": "IIS W3C (ADFS / Exchange / IIS)",
    "alb": "AWS Application Load Balancer", "json": "JSON", "jsonl": "JSON lines", "csv": "CSV",
    "unknown": "Unrecognized",
}


def detect_format(sample: str, name: str) -> str:
    s = sample.lstrip()
    lname = name.lower()
    if s.startswith("#Software") or s.startswith("#Version") or "#Fields:" in sample[:4000]:
        return "w3c"
    if s.startswith("[") or (s.startswith("{") and lname.endswith((".json", ".json.gz"))
                              and not _looks_jsonl(sample)):
        return "json"
    if s.startswith("{"):
        return "jsonl"
    first = s.splitlines()[0] if s else ""
    if _ALB.match(first):
        return "alb"
    if _COMBINED.match(first):
        return "combined"
    if lname.endswith((".csv", ".csv.gz", ".tsv")) or max(first.count(c) for c in ",;\t|") >= 2:
        return "csv"
    return "unknown"


def _looks_jsonl(sample: str) -> bool:
    lines = [ln for ln in sample.splitlines() if ln.strip()][:3]
    if len(lines) < 2:
        return False
    try:
        return all(isinstance(json.loads(ln), dict) for ln in lines[:2])
    except ValueError:
        return False


def _source_label(fmt: str, events: list[Event], keys: dict) -> str:
    k = set(keys)
    if "edgestarttimestamp" in k or "clientrequesturi" in k:
        return "Cloudflare HTTP requests"
    if "properties.clientip" in k or "properties.requesturi" in k:
        return "Azure Front Door / Application Gateway"
    if "actor.alternateid" in k or "client.ipaddress" in k:
        return "Okta System Log"
    if "creationdate" in k and ("operations" in k or "auditdata" in k):
        return "Microsoft 365 Unified Audit Log"
    if "userprincipalname" in k or "status.errorcode" in k or "sign-in error code" in k:
        return "Microsoft Entra ID sign-ins"
    kinds = {e.kind for e in events}
    if fmt in ("csv", "json", "jsonl"):
        if kinds == {"proxy"}:
            return "Proxy / DNS log"
        if kinds == {"audit"}:
            return "Audit log"
        if kinds == {"signin"}:
            return "Sign-in log"
        if kinds == {"http"}:
            return "Web / HTTP log"
    return FORMAT_LABELS.get(fmt, fmt)


def parse_file_ex(path: Path, display_name: Optional[str] = None,
                  field_map: Optional[dict] = None) -> tuple[dict, list[Event]]:
    """Parse one file. Returns (diagnostics, events)."""
    path = Path(path)
    name = display_name or path.name
    overrides = {k: str(v).strip().lower() for k, v in (field_map or {}).items() if k in ALIASES and v}
    with _open_text(path) as fh:
        sample = fh.read(16384)
    if not sample.strip():
        raise ParseError("the file is empty")
    fmt = detect_format(sample, path.name)
    st = Stats()
    events: list[Event] = []
    with _open_text(path) as fh:
        if fmt == "combined":
            events.extend(_parse_combined(_lines(fh), name, st))
        elif fmt == "w3c":
            events.extend(_parse_w3c(_lines(fh), name, st))
        elif fmt == "alb":
            events.extend(_parse_alb(_lines(fh), name, st))
        elif fmt == "csv":
            events.extend(_parse_csv(fh, name, st, overrides))
        elif fmt == "jsonl":
            def recs():
                for n, line in _lines(fh):
                    try:
                        yield n, json.loads(line)
                    except ValueError:
                        yield n, None
            events.extend(_parse_json_records(recs(), name, st, overrides))
        elif fmt == "json":
            if path.suffix.lower() != ".gz" and path.stat().st_size > MAX_JSON_FILE:
                raise ParseError("JSON array file too large; export as JSON-lines instead")
            try:
                data = json.load(fh)
            except ValueError as exc:
                raise ParseError(f"invalid JSON: {exc}") from exc
            if isinstance(data, dict):
                data = data.get("value") or data.get("records") or data.get("data") or [data]
            events.extend(_parse_json_records(enumerate(data, start=1), name, st, overrides))
        else:
            raise ParseError("unrecognized log format - see 'spoor inspect' or the Log sources guide")
    events.sort(key=lambda e: e.ts)
    filled = {}
    for field in ("src", "ua", "user", "path", "status", "host", "dest", "xff", "outcome"):
        n = sum(1 for e in events if getattr(e, field))
        filled[field] = round(n / len(events), 3) if events else 0
    skip_prefix = ("auditdata", "extendedproperties.", "modifiedproperties.", "properties.additionalproperties")
    unmapped = sorted(k for k in st.keys
                      if k and k not in ALIAS_KEYS and k not in overrides.values()
                      and not k.startswith(skip_prefix) and k.count(".") <= 2)
    warnings = []
    if events and filled["src"] < 0.5:
        warnings.append("Fewer than half the records have a source IP. If the IP is in a differently "
                        "named column, map it (field map: src = <column>).")
    if st.lines and not events:
        warnings.append("No records could be read. Check the format, or map the timestamp column (ts = <column>).")
    elif st.lines and st.skipped / max(st.lines, 1) > 0.2:
        warnings.append(f"{st.skipped:,} of {st.lines:,} records were skipped (no timestamp or unreadable line).")
    info = {
        "name": name, "format": fmt, "format_label": _source_label(fmt, events, st.keys),
        "events": len(events), "records": st.lines, "skipped": st.skipped,
        "first": events[0].ts.isoformat() if events else None,
        "last": events[-1].ts.isoformat() if events else None,
        "kinds": {k: sum(1 for e in events if e.kind == k) for k in sorted({e.kind for e in events})},
        "fields": filled, "unmapped_columns": unmapped[:25], "warnings": warnings,
    }
    return info, events


def parse_file(path: Path, display_name: Optional[str] = None, field_map: Optional[dict] = None):
    """Backwards-compatible wrapper: returns (format, events)."""
    info, events = parse_file_ex(path, display_name, field_map)
    return info["format"], events
