"""Find IOCs in free text: refang, match, validate, dedupe."""

from __future__ import annotations

import html
import ipaddress
import re
from collections.abc import Iterable
from email import message_from_bytes, policy
from urllib.parse import urlsplit, urlunsplit

import tldextract

from .models import IOC, IOCType

CONTEXT_CHARS = 80

_REFANG = (
    (re.compile(r"\bhxxp(s?)(?=\W)", re.I), r"http\1"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?", re.I), "."),
)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`|\\^{}]+", re.I)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
_DOMAIN = re.compile(r"(?<![\w.-])(?:[\w-]{1,63}\.)+[^\W\d_][\w-]{1,62}(?![\w-])")
_HASH = re.compile(r"(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])", re.I)
_HASH_TYPES = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}

# Real TLDs that in bare text are nearly always file extensions.
_FILE_LIKE_TLDS = {"zip", "mov", "py", "sh", "pl", "rs", "md", "ps"}
# Reserved names (RFC 2606), accepted so documentation and samples work.
_RESERVED_TLDS = {"example", "test"}
_DOC_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)

# Bundled public suffix snapshot only: extraction never touches the network.
_tld = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def refang(text: str) -> str:
    """Undo common defanging such as hxxp:// and evil[.]com."""
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def decode_email(raw: bytes) -> str:
    """Return headers plus decoded text parts of an .eml file.

    Phishing bodies are often base64 or quoted-printable, which hides IOCs
    from a plain text search.
    """
    message = message_from_bytes(raw, policy=policy.default)
    chunks = [f"{name}: {value}" for name, value in message.items()]
    for part in message.walk():
        if part.get_content_maintype() != "text":
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeError):  # unknown or broken charset
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        chunks.append(html.unescape(body) if part.get_content_subtype() == "html" else body)
    return "\n".join(chunks)


def is_public_ip(value: str) -> bool:
    """True when looking up or hunting for this address makes sense."""
    address = ipaddress.ip_address(value)
    if any(address in network for network in _DOC_NETWORKS):
        return True
    return address.is_global and not address.is_multicast


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _normalise_domain(value: str) -> str | None:
    """Lowercase, convert homoglyph/IDN names to punycode, and check the TLD."""
    try:
        domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if domain.rpartition(".")[2] in _RESERVED_TLDS and "." in domain:
        return domain
    parts = _tld(domain)
    return domain if parts.domain and parts.suffix else None


def _trim_url(url: str) -> str:
    while url:
        last = url[-1]
        unbalanced = (last == ")" and url.count("(") < url.count(")")) or (
            last == "]" and url.count("[") < url.count("]")
        )
        if last in ".,;:!?*" or unbalanced:
            url = url[:-1]
        else:
            break
    return url


def _parse_url(raw: str) -> tuple[str, str, IOCType] | None:
    """Return (normalised URL, host, host type), or None if the host is not valid."""
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return None
    if _valid_ip(host):
        host_type = IOCType.IPV4
    else:
        host_type = IOCType.DOMAIN
        host = _normalise_domain(host) or ""
        if not host:
            return None
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = (f"{userinfo}@" if userinfo else "") + host + (f":{port}" if port else "")
    url = urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))
    return url, host, host_type


def _ignored(host: str, ignore: set[str]) -> bool:
    return any(host == item or host.endswith(f".{item}") for item in ignore)


def extract_iocs(text: str, ignore: Iterable[str] = ()) -> list[IOC]:
    """Return unique IOCs, grouped by type and ordered by first appearance.

    ``ignore`` lists your own domains or IPs; subdomains and URLs on them are
    left out too.
    """
    text = refang(text)
    ignore_set = {item.strip().lower().rstrip(".") for item in ignore if item.strip()}
    found: dict[tuple[IOCType, str], tuple[int, int]] = {}

    def add(kind: IOCType, value: str, start: int, end: int) -> None:
        key = (kind, value)
        if key not in found or start < found[key][0]:
            found[key] = (start, end)

    for match in _URL.finditer(text):
        raw = _trim_url(match.group())
        parsed = _parse_url(raw)
        if parsed is None:
            continue
        url, host, host_type = parsed
        if _ignored(host, ignore_set):
            continue
        span = (match.start(), match.start() + len(raw))
        add(IOCType.URL, url, *span)
        add(host_type, host, *span)

    # Blank out URLs so that paths like /login.php are not read as domains.
    rest = _URL.sub(lambda m: " " * len(m.group()), text)
    for match in _IPV4.finditer(rest):
        if _valid_ip(match.group()) and not _ignored(match.group(), ignore_set):
            add(IOCType.IPV4, match.group(), *match.span())
    for match in _DOMAIN.finditer(rest):
        domain = _normalise_domain(match.group())
        if domain is None or domain.rpartition(".")[2] in _FILE_LIKE_TLDS:
            continue
        if not _ignored(domain, ignore_set):
            add(IOCType.DOMAIN, domain, *match.span())
    for match in _HASH.finditer(text):
        value = match.group().lower()
        add(_HASH_TYPES[len(value)], value, *match.span())

    order = list(IOCType)
    ranked = sorted(found.items(), key=lambda item: (order.index(item[0][0]), item[1][0]))
    return [IOC(kind, value, _snippet(text, start, end)) for (kind, value), (start, end) in ranked]


def _snippet(text: str, start: int, end: int) -> str:
    window = text[max(0, start - CONTEXT_CHARS) : end + CONTEXT_CHARS]
    return " ".join(window.split())
