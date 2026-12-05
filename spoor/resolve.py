"""Find the real client behind load balancers, CDNs and reverse proxies.

If a web log is written behind Cloudflare, an AWS/Azure load balancer or a
reverse proxy, the "source IP" column is often the proxy, not the visitor.
That makes every visitor look like one noisy source. SPOOR fixes that like
a careful proxy does:

- If the logged source is a trusted proxy (yours, private, or auto-detected),
  walk the X-Forwarded-For chain from right to left and take the first address
  that isn't one of your proxies.
- If the logged source is a public address you don't trust, keep it and
  ignore X-Forwarded-For. An attacker can write anything into that header,
  so it is only believed when it was added by your own infrastructure.
"""
from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Iterable

from .model import Event
from .privacy import is_internal_ip


def _nets(values: Iterable[str]):
    out = []
    for v in values or []:
        try:
            out.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return out


def _ip(v: str):
    try:
        return ipaddress.ip_address(v.strip().strip("[]"))
    except ValueError:
        return None


def resolve_clients(events: list[Event], trusted: Iterable[str] = (), auto: bool = True) -> dict:
    trusted_nets = _nets(trusted)
    http = [e for e in events if e.kind == "http" and e.src]
    auto_proxies: set[str] = set()
    warnings: list[str] = []
    if auto and len(http) >= 50:
        counts = Counter(e.src for e in http)
        with_xff = Counter(e.src for e in http if e.xff)
        for src, n in counts.most_common(5):
            share = n / len(http)
            if share >= 0.4 and n >= 50:
                if with_xff[src] / n >= 0.8:
                    auto_proxies.add(src)
                else:
                    warnings.append(
                        f"{src} sent {share:.0%} of all web requests and the logs carry no forwarded-for "
                        "header for it. That is usually a load balancer, CDN or reverse proxy, which hides "
                        "the real visitors. Turn on X-Forwarded-For logging (or use the CDN's own logs) "
                        "for accurate results, and add it to trusted proxies.")

    def is_proxy(addr: str) -> bool:
        ip = _ip(addr)
        if ip is None:
            return False
        if addr in auto_proxies:
            return True
        if any(ip.version == n.version and ip in n for n in trusted_nets):
            return True
        return is_internal_ip(addr)

    rewritten = 0
    proxies_seen: Counter = Counter()
    for e in events:
        if not e.xff or not e.src:
            continue
        if not is_proxy(e.src):
            continue  # public, untrusted peer: its X-Forwarded-For could be forged
        chain = [p.strip().strip('"').strip("[]") for p in e.xff.split(",") if p.strip()]
        client = None
        for hop in reversed(chain):
            if _ip(hop) is None:
                continue
            if is_proxy(hop) and hop != chain[0]:
                continue
            client = hop
            break
        if client and client != e.src:
            proxies_seen[e.src] += 1
            e.via, e.src = e.src, client
            rewritten += 1
    return {
        "rewritten": rewritten,
        "proxies": [{"ip": p, "events": n, "auto": p in auto_proxies} for p, n in proxies_seen.most_common(10)],
        "warnings": warnings,
    }
