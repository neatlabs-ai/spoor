"""Detectors for agentic ("super intelligence") attack-framework behavior.

Each detector maps to behaviors described in:
  FLASH  = FBI FLASH-20261113-001, Threat Overview of ARTEX (13 Nov 2026)
  PSA    = IC3 PSA I-120526-PSA, SI-automated attacks (5 Dec 2026)

Detectors look at timing and shape, not just strings: an agent can change its
user agent, but it still retries in under a second, sprays from rotating
proxies and walks your API schema faster than any person.
"""
from __future__ import annotations

import ipaddress
import json
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict, Counter
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Iterable, Optional

from .iocs import IocIndex, llm_endpoints
from .model import Event, Finding, SEVERITY_ORDER


@dataclass
class Config:
    burst_per_sec: int = 15            # requests in any 1s window
    burst_per_min: int = 300           # requests in any 60s window
    api_fanout_distinct: int = 8       # distinct API routes inside 10s
    fast_retry_seconds: float = 1.0
    fast_retry_min: int = 10
    spray_users: int = 10              # distinct users failing from one source / 30 min
    dist_spray_sources: int = 10       # sources in a low-and-slow distributed spray
    dist_spray_max_per_src: int = 3
    fuzz_distinct_paths: int = 200
    fuzz_404_ratio: float = 0.6
    subdomain_hosts: int = 15
    seq_run: int = 4                   # sequential names created ...
    seq_window_s: int = 60             # ... within this many seconds
    login_loop_cycles: int = 10
    ua_switch_failures: int = 20


@dataclass
class Allowlist:
    nets: list = field(default_factory=list)
    ua_contains: list[str] = field(default_factory=list)
    users: set[str] = field(default_factory=set)
    llm_nets: list = field(default_factory=list)

    @staticmethod
    def _nets(values):
        out = []
        for v in values or []:
            try:
                out.append(ipaddress.ip_network(v, strict=False))
            except ValueError:
                continue
        return out

    @classmethod
    def load(cls, path: Optional[Path]) -> "Allowlist":
        if not path:
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(nets=cls._nets(data.get("ips")),
                   ua_contains=[s.lower() for s in data.get("user_agent_contains", []) if s],
                   users={u.lower() for u in data.get("users", [])},
                   llm_nets=cls._nets(data.get("llm_allowed_sources")))

    @staticmethod
    def _in(nets, ip: str) -> bool:
        try:
            if "/" in ip:   # a grouped IPv6 /64 entity
                net = ipaddress.ip_network(ip, strict=False)
                return any(net.version == n.version and (net.subnet_of(n) or n.subnet_of(net)) for n in nets)
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in nets)

    def ip(self, ip: str) -> bool:
        return self._in(self.nets, ip)

    def ua(self, ua: str) -> bool:
        low = ua.lower()
        return any(s in low for s in self.ua_contains)

    def llm_ok(self, ip: str) -> bool:
        return self._in(self.llm_nets, ip)


# --------------------------------------------------------------------- patterns
ARTEX_UA = re.compile(r"artex", re.I)
FRIENDLY_UA = re.compile(r"authori[sz]ed|security[-_ ]?scan|pen[-_ ]?test|red[-_ ]?team|"
                         r"vuln(?:erability)?[-_ ]?scan|compliance[-_ ]?check|benign", re.I)
AUTOMATION_UA = re.compile(r"headlesschrome|playwright|puppeteer|python-requests|python-httpx|"
                           r"aiohttp|go-http-client|okhttp|curl/|wget/|node-fetch|axios/|"
                           r"java/|libwww|scrapy|httpclient", re.I)
AUTH_PATH = re.compile(
    r"/adfs/(ls|oauth2|services/trust)|/oauth2(/v2\.0)?/(authorize|token)|/ews/exchange\.asmx|"
    r"/owa/auth|/autodiscover/|/microsoft-server-activesync|/login|/signin|/sign-in|/logon|"
    r"/auth(/|$)|/api/(v\d+/)?(auth|login|session|token)|/oauth/token|/saml|/sso", re.I)
LOGIN_PAGE = re.compile(r"/adfs/ls|/login|/signin|/sign-in|/logon|/owa/auth|/authorize", re.I)
SCHEMA_PATH = re.compile(
    r"/openapi\.json|/swagger(\.json|-ui|/)|/v[23]/api-docs|/api-docs|/\$metadata|/graphql|"
    r"/hcmrestapi/resources/[^?]*/describe|/describe$|/\.well-known/openid-configuration|"
    r"/wsdl|\?wsdl|/_api/|/api/schema|/schema\.json", re.I)
ORACLE_HCM = re.compile(r"/hcmrestapi/", re.I)
SEQ_NAME = re.compile(r"^(?P<prefix>.*?\D)?(?P<num>\d{1,6})(?P<ext>\.[A-Za-z0-9]{1,8})?$")
CREATE_OP = re.compile(r"add|create|new|upload|put|write|register|provision", re.I)


def _ev(e: Event) -> dict:
    return {"ts": e.ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "kind": e.kind, "src": e.src, "method": e.method, "path": e.path,
            "query": e.query, "status": e.status, "ua": e.ua, "user": e.user,
            "host": e.host, "dest": e.dest, "outcome": e.outcome, "target": e.target,
            "operation": e.operation, "app": e.app, "file": e.source_file, "line": e.line_no,
            "via": e.via}


def _sample(events: list[Event], n: int = 6) -> list[dict]:
    if len(events) <= n:
        return [_ev(e) for e in events]
    step = max(1, len(events) // n)
    return [_ev(e) for e in events[::step][:n]]


def _finding(detector, title, severity, confidence, entity, summary, events, attack, ref,
             count=None) -> Finding:
    return Finding(detector=detector, title=title, severity=severity, confidence=confidence,
                   entity=entity, summary=summary, evidence=_sample(events), attack=attack,
                   ref=ref, first_seen=events[0].ts if events else None,
                   last_seen=events[-1].ts if events else None,
                   count=len(events) if count is None else count)


def _max_window(times: list, seconds: float) -> tuple[int, int]:
    """Largest number of timestamps inside any window. Returns (count, start_idx)."""
    best, best_i, j = 0, 0, 0
    for i in range(len(times)):
        while times[i] - times[j] > seconds:
            j += 1
        if i - j + 1 > best:
            best, best_i = i - j + 1, j
    return best, best_i


# ===================================================================== detectors
CRAWLER_UA = re.compile(
    r"googlebot|bingbot|duckduckbot|baiduspider|yandexbot|applebot|slurp|facebookexternalhit|linkedinbot|"
    r"twitterbot|ahrefsbot|semrushbot|mj12bot|petalbot|dotbot|gptbot|claudebot|ccbot|perplexitybot|"
    r"amazonbot|uptimerobot|pingdom|statuscake|site24x7|datadogsynthetics|newrelicpinger|better uptime", re.I)
CRAWLER_SOFTEN = {"ENUM001", "ENUM003", "SPD001", "SPD002", "SPD003"}


def soften_crawlers(findings: list[Finding], by_src) -> None:
    for f in findings:
        if f.detector not in CRAWLER_SOFTEN:
            continue
        evs = by_src.get(f.entity) or []
        uas = [e.ua for e in evs if e.ua]
        if len(uas) >= 20 and sum(1 for u in uas if CRAWLER_UA.search(u)) / len(uas) >= 0.9:
            bot = CRAWLER_UA.search(uas[0]).group(0)
            f.severity, f.confidence = "low", "low"
            f.title += f" (self-declared {bot})"
            f.summary += (f" This source identifies itself as {bot}, a known crawler or monitor, so the finding "
                          "is lowered. A user agent can be faked: confirm with a reverse-DNS lookup before "
                          "trusting it.")


def ua_fingerprints(by_src, allow: Allowlist) -> list[Finding]:
    out = []
    for src, evs in by_src.items():
        artex = [e for e in evs if e.ua and ARTEX_UA.search(e.ua)]
        if artex:
            uas = Counter(e.ua for e in artex).most_common(3)
            f = _finding("UA001", "ARTEX user-agent fingerprint", "critical", "high", src,
                         f"{len(artex)} requests carried 'artex' in the user agent "
                         f"(e.g. {uas[0][0][:80]!r}). The PSA lists this as a direct ARTEX fingerprint.",
                         artex, ["T1595", "T1071.001"], "PSA I-120526-PSA")
            f.suppressed = allow.ip(src) or all(allow.ua(e.ua) for e in artex)
            out.append(f)
        friendly = [e for e in evs if e.ua and FRIENDLY_UA.search(e.ua) and not ARTEX_UA.search(e.ua)]
        if friendly:
            f = _finding("UA002", "'Friendly' scanner user agent", "medium", "medium", src,
                         f"{len(friendly)} requests used a reassuring user agent "
                         f"({friendly[0].ua[:80]!r}). The PSA says ARTEX switches to words like "
                         "'authorized' or 'security-scan' to blend in. If this is your own scanner, "
                         "add it to the allowlist.",
                         friendly, ["T1036"], "PSA I-120526-PSA")
            f.suppressed = allow.ip(src) or all(allow.ua(e.ua) for e in friendly)
            out.append(f)
        auto = [e for e in evs if e.ua and AUTOMATION_UA.search(e.ua)
                and (AUTH_PATH.search(e.path) or e.kind == "signin")]
        if len(auto) >= 5:
            f = _finding("UA003", "Browser automation against login flows", "low", "medium", src,
                         f"{len(auto)} login requests came from automation tooling "
                         f"({', '.join(sorted({AUTOMATION_UA.search(e.ua).group(0) for e in auto}))}). The PSA describes Playwright scripts driving "
                         "login workflows. Low on its own; it matters when it stacks with other findings.",
                         auto, ["T1110.003", "T1059"], "PSA I-120526-PSA")
            f.suppressed = allow.ip(src)
            out.append(f)
    return out


def ua_switch(by_src, cfg: Config, allow: Allowlist) -> list[Finding]:
    out = []
    for src, evs in by_src.items():
        fails, prev_ua = 0, None
        for i, e in enumerate(evs):
            if not e.ua:
                continue
            if prev_ua and e.ua != prev_ua and fails >= cfg.ua_switch_failures:
                window = evs[max(0, i - 3): i + 3]
                friendly = bool(FRIENDLY_UA.search(e.ua))
                f = _finding("UA004", "User agent changed after enumeration",
                             "high" if friendly else "medium", "medium", src,
                             f"After {fails} failed requests this source switched user agent from "
                             f"{prev_ua[:60]!r} to {e.ua[:60]!r}"
                             + (" - a reassuring keyword, as the PSA describes." if friendly else "."),
                             window, ["T1036", "T1595.003"], "PSA I-120526-PSA", count=fails)
                f.suppressed = allow.ip(src) or allow.ua(e.ua)
                out.append(f)
                break
            if e.failed:
                fails += 1
            prev_ua = e.ua
    return out


def _best_window(items: list, horizon_s: float, key, extra=None, accept=None):
    """Sliding window over time-sorted items, one pass (O(n)).

    Returns (distinct_keys, start, end) for the window with the most distinct keys
    that passes `accept(distinct, size, extra_count)`. `extra` marks items to count
    (e.g. error responses).
    """
    counts: Counter = Counter()
    ex = 0
    j = 0
    best = (0, 0, -1)
    ts = [x.ts.timestamp() for x in items]
    keys = [key(x) for x in items]
    flags = [bool(extra(x)) if extra else False for x in items]
    for i in range(len(items)):
        counts[keys[i]] += 1
        ex += flags[i]
        while ts[i] - ts[j] > horizon_s:
            counts[keys[j]] -= 1
            if not counts[keys[j]]:
                del counts[keys[j]]
            ex -= flags[j]
            j += 1
        d = len(counts)
        if d > best[0] and (accept is None or accept(d, i - j + 1, ex)):
            best = (d, j, i)
    return best


def machine_speed(by_src, cfg: Config, allow: Allowlist) -> list[Finding]:
    out = []
    for src, evs in by_src.items():
        if len(evs) < cfg.burst_per_sec:
            continue
        times = [e.ts.timestamp() for e in evs]
        per_sec, i1 = _max_window(times, 1.0)
        per_min, i2 = _max_window(times, 60.0)
        if per_sec >= cfg.burst_per_sec or per_min >= cfg.burst_per_min:
            seg = evs[i1:i1 + per_sec] if per_sec >= cfg.burst_per_sec else evs[i2:i2 + per_min]
            f = _finding("SPD001", "Machine-speed traffic bursts", "medium", "medium", src,
                         f"Peak of {per_sec} requests in one second and {per_min} in one minute. "
                         "Both alerts describe compressed bursts no person produces by hand. Shared NAT, mobile "
                         "carriers and API integrations can also do this, so on its own it is a lead, not a verdict.",
                         seg, ["T1595.002"], "FLASH + PSA", count=len(evs))
            f.suppressed = allow.ip(src)
            out.append(f)
        # many distinct API routes in a short window ("querying multiple APIs in quick succession")
        api = [e for e in evs if "/api" in e.path.lower() or e.path.lower().startswith("/v1")]
        if len(api) >= cfg.api_fanout_distinct:
            best, j, i = _best_window(api, 10, key=lambda x: re.sub(r"/\d+", "/{id}", x.path.lower()))
            best_seg = api[j:i + 1]
            if best >= cfg.api_fanout_distinct:
                f = _finding("SPD002", "Rapid fan-out across API routes", "medium", "medium", src,
                             f"{best} different API routes hit inside 10 seconds. The PSA describes "
                             "agents querying multiple APIs in quick succession.",
                             best_seg, ["T1595", "T1526"], "PSA I-120526-PSA", count=best)
                f.suppressed = allow.ip(src)
                out.append(f)
    return out


def fast_adaptive_retry(by_src, cfg: Config, allow: Allowlist) -> list[Finding]:
    out = []
    for src, evs in by_src.items():
        hits = []
        for a, b in zip(evs, evs[1:]):
            if not a.failed:
                continue
            dt = (b.ts - a.ts).total_seconds()
            if 0 <= dt < cfg.fast_retry_seconds and (a.path, a.query, a.user, a.method) != (b.path, b.query, b.user, b.method):
                hits.append(b)
        targets = Counter(re.sub(r"/\d+", "/{id}", h.path) + "|" + h.user for h in hits)
        top_share = targets.most_common(1)[0][1] / len(hits) if hits else 1
        # A token refresh or a client retry goes to the SAME place every time; an agent
        # tries something different each time. Require variety.
        if len(hits) >= cfg.fast_retry_min and len(targets) >= cfg.fast_retry_min // 2 + 3 and top_share < 0.5:
            f = _finding("SPD003", "Sub-second change of approach after failures", "high", "medium", src,
                         f"{len(hits)} times this source failed and came back with a different request "
                         f"in under {cfg.fast_retry_seconds:g}s. The PSA calls out quick, sometimes "
                         "sub-second, changes after failed requests - an agent loop, not a person.",
                         hits, ["T1595", "T1190"], "PSA I-120526-PSA")
            f.suppressed = allow.ip(src)
            out.append(f)
    return out


def _auth_events(evs: Iterable[Event]) -> list[Event]:
    return [e for e in evs if e.kind == "signin" or (e.kind == "http" and AUTH_PATH.search(e.path)
                                                     and e.method in ("POST", "GET", ""))]


def password_spray(by_src, all_events, cfg: Config, allow: Allowlist) -> list[Finding]:
    out = []
    # 1) one source, many accounts
    for src, evs in by_src.items():
        auth = _auth_events(evs)
        fails = [e for e in auth if e.failed and e.user]
        if not fails:
            continue
        best, j, i = _best_window(fails, 1800, key=lambda x: x.user.lower())
        seg = fails[j:i + 1]
        if best >= cfg.spray_users:
            last = seg[-1].ts
            failed_users = {e.user.lower() for e in seg}
            wins = [e for e in auth if e.outcome == "success" and e.user and e.ts >= seg[0].ts
                    and e.ts <= last + timedelta(hours=6)]
            recovered = {e.user.lower() for e in wins} & failed_users
            targets = _target_label(seg)
            if len(recovered) / len(failed_users) >= 0.5:
                # Most accounts that failed signed in fine moments later from the same place:
                # people mistyping after a password change on a shared network, not a spray.
                f = _finding("AUTH001", "Many sign-in failures from a shared address", "low", "low", src,
                             f"{best} accounts failed sign-in from this source within 30 minutes against {targets}, "
                             f"but {len(recovered)} of them signed in successfully shortly after from the same "
                             "address. That is the pattern of people mistyping after a password change on an "
                             "office or VPN network, not a spray. Listed for context.",
                             seg[:20] + wins[:5], ["T1110.003"], "FLASH + PSA", count=len(seg))
                f.suppressed = allow.ip(src)
                out.append(f)
                continue
            sev = "critical" if wins else "high"
            summary = (f"{best} different accounts failed sign-in from this source within 30 minutes "
                       f"against {targets}.")
            if wins:
                summary += (f" Then {len(wins)} sign-in(s) SUCCEEDED - the PSA warns of fast use of "
                            "newly discovered credentials. Treat these accounts as compromised.")
            f = _finding("AUTH001", "Password spraying" + (" followed by success" if wins else ""),
                         sev, "high", src, summary, seg + wins, ["T1110.003", "T1078"],
                         "FLASH + PSA", count=len(seg))
            f.suppressed = allow.ip(src)
            out.append(f)
    # 2) distributed low-and-slow spray through rotating proxies
    auth_fail = [e for e in _auth_events(all_events) if e.failed and e.user and e.src]
    auth_fail.sort(key=lambda e: e.ts)
    if auth_fail:
        # incremental window: per-source counts and users, re-evaluated at a stride (fast on big tenants)
        j = 0
        best = None
        per_src: Counter = Counter()
        src_users: dict[str, Counter] = defaultdict(Counter)
        tsf = [e.ts.timestamp() for e in auth_fail]
        n = len(auth_fail)
        for i, e in enumerate(auth_fail):
            per_src[e.src] += 1
            src_users[e.src][e.user.lower()] += 1
            while tsf[i] - tsf[j] > 3600:
                old = auth_fail[j]
                per_src[old.src] -= 1
                src_users[old.src][old.user.lower()] -= 1
                if not src_users[old.src][old.user.lower()]:
                    del src_users[old.src][old.user.lower()]
                if not per_src[old.src]:
                    del per_src[old.src]
                    del src_users[old.src]
                j += 1
            if len(per_src) < cfg.dist_spray_sources or (i % 25 and i != n - 1):
                continue
            light = {s for s, c in per_src.items() if c <= cfg.dist_spray_max_per_src}
            if len(light) < cfg.dist_spray_sources:
                continue
            users = set().union(*(src_users[s].keys() for s in light))
            if len(users) >= cfg.spray_users and (not best or len(light) > best[0]):
                best = (len(light), [x for x in auth_fail[j:i + 1] if x.src in light], users)
        if best:
            n_src, seg, users = best
            f = _finding("AUTH002", "Distributed spray through rotating proxies", "high", "medium",
                         "multiple sources",
                         f"{n_src} different IPs each tried {cfg.dist_spray_max_per_src} or fewer "
                         f"logins, together covering {len(users)} accounts within an hour, against "
                         f"{_target_label(seg)}. The PSA describes password spraying through proxy "
                         "infrastructure; per-IP lockouts will not catch this.",
                         seg, ["T1110.003", "T1090.003"], "PSA I-120526-PSA")
            f.evidence = _sample(seg, 8)
            f.related = sorted({source_key(e.src) for e in seg})
            out.append(f)
    return out


def _target_label(evs: list[Event]) -> str:
    labels = Counter()
    for e in evs:
        p = e.path.lower()
        if "/adfs/" in p:
            labels["ADFS"] += 1
        elif "b2clogin" in (e.host or "").lower() or "/oauth2/v2.0" in p:
            labels["Azure AD / B2C"] += 1
        elif "/ews/" in p or "/autodiscover" in p or "/owa/" in p or "activesync" in p:
            labels["Exchange (EWS/OWA)"] += 1
        elif e.kind == "signin":
            labels[f"Entra sign-in ({e.app})" if e.app else "Entra sign-in"] += 1
        else:
            labels["web login"] += 1
    return ", ".join(k for k, _ in labels.most_common(3)) or "login endpoints"


def login_loops(by_src, cfg: Config, allow: Allowlist) -> list[Finding]:
    out = []
    for src, evs in by_src.items():
        cycles, seg, last_get = 0, [], None
        for e in evs:
            if e.kind != "http" or not LOGIN_PAGE.search(e.path):
                continue
            if e.method == "GET":
                last_get = e
            elif e.method == "POST" and last_get and 0 <= (e.ts - last_get.ts).total_seconds() < 2:
                cycles += 1
                seg.extend([last_get, e])
                last_get = None
        if cycles >= cfg.login_loop_cycles:
            f = _finding("AUTH003", "Scripted login loop (CSRF token harvesting)", "medium", "medium", src,
                         f"{cycles} fetch-the-login-page-then-post cycles, each under 2 seconds. The PSA "
                         "describes Playwright scripts harvesting CSRF tokens to drive login workflows.",
                         seg, ["T1110", "T1539"], "PSA I-120526-PSA", count=cycles)
            f.suppressed = allow.ip(src)
            out.append(f)
    return out


def enumeration(by_src, cfg: Config, allow: Allowlist) -> list[Finding]:
    out = []
    for src, evs in by_src.items():
        web = [e for e in evs if e.kind == "http"]
        if not web:
            continue
        # directory fuzzing
        d, j, i = _best_window(
            web, 600, key=lambda x: x.path, extra=lambda x: x.status in (404, 403, 400, 405),
            accept=lambda dist, size, errs: dist >= cfg.fuzz_distinct_paths and errs / size >= cfg.fuzz_404_ratio)
        best = (0, 0.0, [])
        if d:
            seg = web[j:i + 1]
            best = (d, sum(1 for e in seg if e.status in (404, 403, 400, 405)) / len(seg), seg)
        if best[0]:
            f = _finding("ENUM001", "Web directory fuzzing", "medium", "high", src,
                         f"{best[0]} distinct paths in 10 minutes with {best[1]:.0%} errors. The FLASH "
                         "cites fuzzing of 500+ requests during initial recon.",
                         best[2], ["T1595.003"], "FLASH-20261113-001", count=len(best[2]))
            f.suppressed = allow.ip(src)
            out.append(f)
        # API schema / metadata collection
        schema = [e for e in web if SCHEMA_PATH.search(e.path + ("?" + e.query if e.query else ""))
                  or "__schema" in e.query]
        kinds = {re.sub(r"/[^/]*\d[^/]*", "/{v}", e.path.lower()) for e in schema}
        hcm = [e for e in schema if ORACLE_HCM.search(e.path)]
        if hcm or len(kinds) >= 3:
            f = _finding("ENUM002", "API schema collection" + (" (Oracle HCM)" if hcm else ""),
                         "high" if hcm else "medium", "medium", src,
                         f"Requested {len(kinds)} schema/metadata endpoints"
                         + (f", including {len(hcm)} Oracle HCM describe calls" if hcm else "")
                         + ". The PSA names Oracle HCM API schema collection; agents read your schema "
                           "to plan their next requests.",
                         schema, ["T1595", "T1526"], "PSA I-120526-PSA")
            f.suppressed = allow.ip(src)
            out.append(f)
        # many virtual hosts from one source (follows Certificate Transparency mining)
        hosts = {e.host.lower() for e in web if e.host}
        if len(hosts) >= cfg.subdomain_hosts:
            f = _finding("ENUM003", "Sweep across many subdomains", "medium", "medium", src,
                         f"This source hit {len(hosts)} different hostnames. The PSA describes "
                         "Certificate Transparency mining and extensive subdomain enumeration; "
                         "forgotten subdomains are what it is looking for.",
                         [e for e in web if e.host][:50], ["T1596.003", "T1590.002"], "PSA I-120526-PSA",
                         count=len(hosts))
            f.suppressed = allow.ip(src)
            out.append(f)
    return out


def sequential_names(all_events, cfg: Config, allow: Optional["Allowlist"] = None) -> list[Finding]:
    groups: dict[str, list[tuple[int, Event, str]]] = defaultdict(list)
    for e in all_events:
        name = ""
        if e.kind == "audit" and (CREATE_OP.search(e.operation) or not e.operation):
            name = e.target or e.user
        elif e.kind == "http" and e.method in ("PUT", "POST") and e.status < 400:
            base = e.path.rstrip("/").rsplit("/", 1)[-1]
            if "." in base:
                name = base
        if not name:
            continue
        local = name.split("@", 1)
        m = SEQ_NAME.match(local[0])
        if not m or not m.group("prefix"):
            continue
        key = (m.group("prefix") or "") + "#" + (m.group("ext") or "") + ("@" + local[1] if len(local) > 1 else "")
        groups[key.lower()].append((int(m.group("num")), e, name))
    out = []
    for key, items in groups.items():
        items.sort(key=lambda t: t[1].ts)
        run = [items[0]] if items else []
        best: list = []
        for prev, cur in zip(items, items[1:]):
            if cur[0] == run[-1][0] + 1 and (cur[1].ts - run[0][1].ts).total_seconds() <= cfg.seq_window_s:
                run.append(cur)
            else:
                run = [cur]
            if len(run) > len(best):
                best = list(run)
        if len(best) >= cfg.seq_run:
            evs = [t[1] for t in best]
            names = [t[2] for t in best]
            actor = Counter(e.src or e.user for e in evs).most_common(1)[0][0] or key
            span = (evs[-1].ts - evs[0].ts).total_seconds()
            is_acct = evs[0].kind == "audit"
            f = _finding("SEQ001", "Sequentially numbered " + ("accounts" if is_acct else "files")
                         + " created in seconds", "high", "high", actor,
                         f"{len(best)} {'accounts' if is_acct else 'files'} ({names[0]} ... {names[-1]}) "
                         f"created within {span:.0f}s. The PSA lists sequential file names and account "
                         "names created within seconds as ARTEX fingerprints. If this was your own "
                         "provisioning or onboarding script, add its account or host to the allowlist.",
                         evs, ["T1136", "T1105"] if is_acct else ["T1105", "T1074"], "PSA I-120526-PSA")
            if allow is not None:
                f.suppressed = any(allow.ip(e.src) or (e.user and e.user.lower() in allow.users) for e in evs)
            out.append(f)
    return out


def llm_egress(all_events, allow: Allowlist) -> list[Finding]:
    ref = llm_endpoints()
    endpoints, resellers = ref["endpoints"], ref["resellers"]

    def provider(dest: str):
        d = dest.lower()
        while d:
            if d in resellers:
                return resellers[d], True
            if d in endpoints:
                return endpoints[d], False
            if "." not in d:
                return None
            d = d.split(".", 1)[1]
        return None

    per_src: dict[str, list[tuple[Event, str, bool]]] = defaultdict(list)
    for e in all_events:
        dest = e.dest or (e.host if e.kind == "proxy" else "")
        if not dest:
            continue
        hit = provider(dest)
        if hit:
            per_src[e.src or "unknown"].append((e, hit[0], hit[1]))
    out = []
    live = {src: hits for src, hits in per_src.items() if not (allow.llm_ok(src) or allow.ip(src))}
    counts = sorted(len(h) for h in live.values()) or [0]
    median = counts[len(counts) // 2]
    widespread = len(live) >= 10
    grouped = []
    for src, hits in per_src.items():
        evs = [h[0] for h in hits]
        provs = sorted({h[1] for h in hits})
        reseller = any(h[2] for h in hits)
        outlier = widespread and len(evs) >= max(50, 5 * median)
        if widespread and not reseller and not outlier and src in live:
            grouped.append((src, evs, provs))
            continue
        why = (" This host made far more calls than the other AI users here." if outlier else "")
        f = _finding("LLM001", "Server talking to LLM APIs" + (" via a reseller" if reseller else ""),
                     "high" if reseller else "medium", "medium" if reseller or outlier else "low", src,
                     f"{len(evs)} calls to {', '.join(provs)}.{why} The FLASH lists unexpected outbound calls "
                     "to LLM endpoints as a behavioral indicator: an agent framework on a compromised "
                     "host has to reach a model. Expected if this host is an approved AI user - "
                     "allowlist it (llm_allowed_sources).",
                     evs, ["T1071.001", "T1102"], "FLASH-20261113-001")
        f.suppressed = allow.llm_ok(src) or allow.ip(src)
        out.append(f)
    if grouped:
        allev = sorted((e for _, evs, _ in grouped for e in evs), key=lambda e: e.ts)
        provs = sorted({p for _, _, ps in grouped for p in ps})
        f = _finding("LLM002", f"AI service use across {len(grouped)} hosts", "info", "low",
                     f"{len(grouped)} internal hosts",
                     f"{len(grouped)} internal hosts called {', '.join(provs)} at similar, ordinary volumes. That looks "
                     "like everyday use of approved AI tools, so these hosts are not scored. Hosts that call a "
                     "reseller or far exceed the others are listed separately. Add the subnets you approve to "
                     "llm_allowed_sources to keep future reports clean.",
                     allev, ["T1071.001"], "FLASH-20261113-001", count=len(allev))
        f.related = []
        out.append(f)
    return out


def ioc_matches(all_events, index: IocIndex, allow: Allowlist) -> list[Finding]:
    per: dict[str, list[tuple[Event, str, str, str]]] = defaultdict(list)
    for e in all_events:
        hit = index.match_ip(e.src)
        if hit:
            per[source_key(e.src)].append((e, e.src, *hit))
        for d in (e.dest, e.host):
            if d:
                hd = index.match_domain(d)
                if hd:
                    per[e.src or d].append((e, d, *hd))
    out = []
    for ent, hits in per.items():
        evs = [h[0] for h in hits]
        sets = sorted({h[2] for h in hits})
        ctx = next((h[3] for h in hits if h[3]), "")
        f = _finding("IOC001", "Matches a published indicator", "high", "low", ent,
                     f"{len(evs)} events matched indicator(s) {', '.join(sorted({h[1] for h in hits}))[:120]} "
                     f"from set(s): {', '.join(sets)}. {('Context: ' + ctx[:140] + '. ') if ctx else ''}"
                     "Indicators are historical and cloud IPs get reassigned - confidence comes from "
                     "the behavior findings next to this one, not the IP alone.",
                     evs, ["T1583"], "FLASH + PSA indicator lists")
        f.suppressed = allow.ip(ent)
        out.append(f)
    return out


def non_human_identity(by_src, findings_by_entity) -> list[Finding]:
    out = []
    for src, evs in by_src.items():
        flagged = [f for f in findings_by_entity.get(src, []) if not f.suppressed]
        if not flagged:
            continue
        nhi = [e for e in evs if e.is_service or "client_credentials" in e.query.lower()
               or (e.kind == "signin" and e.user and re.match(r"^[0-9a-f\-]{36}$", e.user, re.I))]
        if nhi:
            names = sorted({e.user or "client_credentials grant" for e in nhi})[:5]
            f = _finding("NHI001", "Non-human identity used by a suspicious source", "high", "medium", src,
                         f"This source already shows attack behavior and also used service identities "
                         f"({', '.join(names)}). The PSA says these campaigns hijack service accounts and "
                         "API tokens instead of dropping malware. Preserve the logs first, then rotate "
                         "those credentials.",
                         nhi, ["T1078.004", "T1528"], "PSA I-120526-PSA")
            out.append(f)
    return out


# ======================================================================= engine
SEV_POINTS = {"critical": 45, "high": 25, "medium": 12, "low": 4, "info": 0}


def points(f: Finding) -> int:
    """Severity points, with one deliberate exception: a genuine password spray (many accounts,
    mostly failing, not a typo storm) is an attack on its own, agentic or not, so it lands a
    source at 'suspicious' even without other signals."""
    if f.detector == "AUTH001" and f.severity == "high":
        return 40
    return SEV_POINTS[f.severity]


def source_key(ip: str) -> str:
    """IPv6 attackers rotate freely inside one /64, so score IPv6 per /64; IPv4 per address."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if a.version == 6 and not (a.is_loopback or a.is_link_local):
        return str(ipaddress.ip_network(f"{a}/64", strict=False))
    return ip


def verdict(score: int) -> str:
    if score >= 70:
        return "Likely agentic attack"
    if score >= 40:
        return "Suspicious automation"
    if score >= 15:
        return "Worth a look"
    return "Low"


def run(events: list[Event], cfg: Optional[Config] = None, allow: Optional[Allowlist] = None,
        index: Optional[IocIndex] = None) -> dict:
    cfg = cfg or Config()
    allow = allow or Allowlist()
    events = sorted(events, key=lambda e: e.ts)
    by_src: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.src and e.kind in ("http", "signin"):
            by_src[source_key(e.src)].append(e)

    findings: list[Finding] = []
    findings += ua_fingerprints(by_src, allow)
    findings += ua_switch(by_src, cfg, allow)
    findings += machine_speed(by_src, cfg, allow)
    findings += fast_adaptive_retry(by_src, cfg, allow)
    findings += password_spray(by_src, events, cfg, allow)
    findings += login_loops(by_src, cfg, allow)
    findings += enumeration(by_src, cfg, allow)
    findings += sequential_names(events, cfg, allow)
    findings += llm_egress(events, allow)
    if index is not None:
        findings += ioc_matches(events, index, allow)

    soften_crawlers(findings, by_src)
    by_entity: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_entity[f.entity].append(f)
        for rel in f.related:
            if rel != f.entity:
                by_entity[rel].append(f)
    findings += non_human_identity(by_src, by_entity)
    by_entity = defaultdict(list)
    for f in findings:
        by_entity[f.entity].append(f)
        for rel in f.related:
            if rel != f.entity:
                by_entity[rel].append(f)

    entities = []
    for ent, fs in by_entity.items():
        if all(f.severity == "info" for f in fs):
            continue  # context-only findings (e.g. org-wide AI use) are not a source to rank
        live = [f for f in fs if not f.suppressed]
        score = sum(points(f) for f in {id(f): f for f in live}.values())
        dets = {f.detector for f in live}
        if len(dets) >= 3:
            score += 15  # independent behaviors agreeing is what makes this an agent
        # an IOC hit alone shouldn't read as confirmed
        if dets == {"IOC001"}:
            score = min(score, 30)
        score = min(100, score)
        evs = by_src.get(ent, [])
        entities.append({
            "entity": ent,
            "score": score,
            "verdict": verdict(score),
            "detectors": sorted(dets),
            "suppressed": sorted({f.detector for f in fs if f.suppressed}),
            "events": len(evs),
            "first_seen": (evs[0].ts if evs else min((f.first_seen for f in fs if f.first_seen), default=None)),
            "last_seen": (evs[-1].ts if evs else max((f.last_seen for f in fs if f.last_seen), default=None)),
            "user_agents": [u for u, _ in Counter(e.ua for e in evs if e.ua).most_common(4)],
            "users": len({e.user.lower() for e in evs if e.user}),
            "timeline": _histogram(evs),
        })
    entities.sort(key=lambda x: (-x["score"], x["entity"]))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.suppressed, f.entity))
    return {"findings": findings, "entities": entities, "event_count": len(events),
            "sources": len(by_src)}


def _histogram(evs: list[Event], buckets: int = 48) -> list[int]:
    if not evs:
        return []
    t0, t1 = evs[0].ts.timestamp(), evs[-1].ts.timestamp()
    span = max(t1 - t0, 1.0)
    h = [0] * buckets
    for e in evs:
        h[min(buckets - 1, int((e.ts.timestamp() - t0) / span * buckets))] += 1
    return h
