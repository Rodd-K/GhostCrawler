"""Indicator extraction: CVEs, IPv4s, domains, URLs and file hashes from free text.

Threat-intel text is frequently "defanged" (hxxp://evil[.]com) so it can't be clicked
by accident. We refang on input and always store the normalised, refanged value;
the UI defangs again for display.

Known limits (kept deliberately conservative):
  * A bare dotted quad like "1.2.3.4" can be a version number. We skip it when it is
    directly preceded by "v"/"version", and skip all non-public addresses.
  * Domains are matched by shape. File names such as "payload.exe" are filtered with
    a blocklist of common file extensions; expect to tune this against real feeds.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

ALL_TYPES = frozenset({"cve", "ipv4", "domain", "url", "md5", "sha1", "sha256"})


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str


_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s<>\"'`]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_DOMAIN_RE = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])",
    re.IGNORECASE,
)
_HASH_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_VERSION_PREFIX_RE = re.compile(r"(?:\bv|\bversion\s+)$", re.IGNORECASE)

# Things that look like a TLD but are really file extensions / code identifiers.
_NOT_TLDS = frozenset(
    """
    exe dll sys bat cmd ps1 vbs js jse mjs ts py pyc rb pl php phtml asp aspx jsp jspx cgi sh
    so dylib jar war class lnk msi scr dat bin img iso tmp bak log txt md rst csv tsv json xml
    yml yaml toml ini cfg conf config css scss html htm xhtml pdf doc docx xls xlsx ppt pptx
    rtf zip rar gz tgz tar bz2 7z png jpg jpeg gif svg ico bmp webp mp3 mp4 avi mov c h cpp
    hpp cs go rs java kt swift sql db sqlite lock pem crt key cer
    """.split()
)

_DEFANG_SUBS = (
    (re.compile(r"\bhxxp(s?)(?=://|\[:\]|\(:\))", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp(s?)(?=://)", re.IGNORECASE), r"ftp\1"),
    (re.compile(r"\[:\]|\(:\)"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[/\]"), "/"),
)


def refang(text: str) -> str:
    """Undo common defanging so extraction regexes see the real value."""
    for pattern, repl in _DEFANG_SUBS:
        text = pattern.sub(repl, text)
    return text


def defang(indicator_type: str, value: str) -> str:
    """Make a value safe to display (not clickable)."""
    if indicator_type == "url":
        return re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE).replace(".", "[.]")
    if indicator_type in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    return value


def _norm_url(raw: str) -> str | None:
    raw = raw.rstrip(".,;:!?)]}'\"")
    try:
        parts = urlsplit(raw)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https", "ftp", "ftps") or not host:
        return None
    netloc = host.lower()
    if parts.port:
        netloc += f":{parts.port}"
    rest = raw[raw.index("://") + 3 :]
    tail = rest[len(parts.netloc) :] if rest.startswith(parts.netloc) else (parts.path or "")
    return f"{parts.scheme.lower()}://{netloc}{tail}"


def _is_public_ipv4(text: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        return False  # also rejects leading zeros and octets > 255
    return ip.is_global and not ip.is_multicast


def _plausible_hash(h: str) -> bool:
    h = h.lower()
    return any(c.isdigit() for c in h) and any(c.isalpha() for c in h)


def extract_indicators(text: str, types: set[str] | frozenset[str] | None = None) -> list[Indicator]:
    """Return de-duplicated indicators in order of first appearance."""
    wanted = ALL_TYPES if types is None else frozenset(types)
    text = refang(text or "")
    found: list[tuple[int, Indicator]] = []

    if "cve" in wanted:
        for m in _CVE_RE.finditer(text):
            found.append((m.start(), Indicator("cve", m.group(0).upper())))

    if "url" in wanted:
        for m in _URL_RE.finditer(text):
            url = _norm_url(m.group(0))
            if url:
                found.append((m.start(), Indicator("url", url)))

    if "ipv4" in wanted:
        for m in _IPV4_RE.finditer(text):
            if _VERSION_PREFIX_RE.search(text[max(0, m.start() - 9) : m.start()]):
                continue
            if _is_public_ipv4(m.group(0)):
                found.append((m.start(), Indicator("ipv4", m.group(0))))

    if wanted & {"md5", "sha1", "sha256"}:
        by_len = {32: "md5", 40: "sha1", 64: "sha256"}
        for m in _HASH_RE.finditer(text):
            kind = by_len[len(m.group(0))]
            if kind in wanted and _plausible_hash(m.group(0)):
                found.append((m.start(), Indicator(kind, m.group(0).lower())))

    if "domain" in wanted:
        for m in _DOMAIN_RE.finditer(text):
            dom = m.group(1).lower().rstrip(".")
            tld = dom.rsplit(".", 1)[-1]
            if tld in _NOT_TLDS or _is_public_ipv4(dom):
                continue
            found.append((m.start(), Indicator("domain", dom)))

    found.sort(key=lambda pair: pair[0])
    seen: set[Indicator] = set()
    result: list[Indicator] = []
    for _, ind in found:
        if ind not in seen:
            seen.add(ind)
            result.append(ind)
    return result
