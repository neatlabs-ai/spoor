"""Privacy and output-safety helpers.

Everything that leaves SPOOR (HTML, JSON, CSV, terminal) passes through here:
- secrets in query strings are always masked, in every output mode
- share-safe mode pseudonymizes usernames, internal IPs and hostnames
- indicators are defanged so nobody clicks them by accident
- CSV cells are guarded against spreadsheet formula injection
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
from urllib.parse import parse_qsl, urlencode

# Query-string keys whose values must never be written anywhere.
SECRET_KEYS = re.compile(
    r"(pass(word)?|pwd|secret|token|access_token|refresh_token|id_token|code|"
    r"assertion|samlresponse|samlrequest|wresult|sig|signature|key|apikey|api_key|"
    r"session|sessionid|auth|authorization|credential|otp|pin|client_secret|csrf|"
    r"xsrf|__requestverificationtoken|jwt|bearer)",
    re.I,
)
MASK = "[redacted]"

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
_LONG_SECRET = re.compile(r"\b(?:sk|pk|ghp|gho|xox[abp]|AKIA)[A-Za-z0-9_\-]{12,}\b")


def scrub_query(query: str) -> str:
    """Mask values of secret-looking parameters. Always on."""
    if not query:
        return ""
    query = query.lstrip("?")
    try:
        pairs = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        return scrub_text(query)
    if not pairs:
        return scrub_text(query)
    out = [(k, MASK if SECRET_KEYS.search(k) else scrub_text(v)) for k, v in pairs]
    return urlencode(out, safe="[]")


def scrub_text(text: str) -> str:
    """Mask tokens that look like credentials inside free text. Always on."""
    if not text:
        return text
    text = _JWT.sub("[redacted-jwt]", text)
    return _LONG_SECRET.sub("[redacted-key]", text)


# "Internal" means address space an organization runs itself. Documentation
# ranges (RFC 5737) are deliberately NOT internal: Python's is_private says
# they are, but they behave like public internet addresses in demos and tests.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def is_internal_ip(value: str) -> bool:
    v = str(value).strip().strip("[]")
    try:
        if "/" in v:
            net = ipaddress.ip_network(v, strict=False)
            return any(net.version == n.version and net.subnet_of(n) for n in INTERNAL_NETS)
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in INTERNAL_NETS)


def defang(value: str) -> str:
    """1.2.3.4 -> 1.2.3[.]4, evil.com -> evil[.]com, http -> hxxp."""
    if not value:
        return value
    v = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
    idx = v.rfind(".")
    if idx > 0:
        v = v[:idx] + "[.]" + v[idx + 1:]
    return v


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    """Stop a log value like =HYPERLINK(...) running when a CSV is opened."""
    s = "" if value is None else str(value)
    if s.startswith(_FORMULA_START):
        return "'" + s
    return s


class Redactor:
    """Consistent pseudonyms for one run (salt is random and never stored).

    The same user always maps to the same alias inside one report, so the
    analysis still reads correctly, but aliases cannot be reversed or linked
    across reports.
    """

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self._salt = secrets.token_bytes(16)

    def _alias(self, prefix: str, value: str) -> str:
        h = hashlib.blake2s(value.encode("utf-8", "ignore"), key=self._salt, digest_size=4).hexdigest()
        return f"{prefix}-{h}"

    def user(self, value: str) -> str:
        if not self.enabled or not value:
            return value
        return self._alias("user", value.lower())

    def ip(self, value: str) -> str:
        # External attacker IPs are the indicators people need to share;
        # internal addresses describe your network, so they are hidden.
        if not self.enabled or not value:
            return value
        return self._alias("internal-ip", value) if is_internal_ip(value) else value

    def host(self, value: str) -> str:
        if not self.enabled or not value:
            return value
        return self._alias("host", value.lower())

    def text(self, value: str) -> str:
        value = scrub_text(value)
        if not self.enabled or not value:
            return value
        value = _EMAIL.sub(lambda m: self.user(m.group(0)), value)
        return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
                      lambda m: self.ip(m.group(0)), value)
