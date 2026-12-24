from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from specter_api.scanning import View, regions_near, scan

MAX_IOCS = 100
MAX_IOC_LENGTH = 2048
MAX_IOC_CANDIDATES = 2000
MAX_DISTINCT_URL_TEXTS = 20_000

URL_PATTERN = re.compile(rb"https?://[a-z0-9._~:/?#\[\]@!$&()*+,;=%-]{1,2040}")
JOINED_URL_BOUNDARY = re.compile(rb"(?<=[,;)\]])(?=https?://)", re.IGNORECASE)
HTML_ENTITY_TAIL = re.compile(r"&(?:quot|apos|lt|gt|nbsp|#\d{1,5}|#x[0-9a-f]{1,5});.*$", re.IGNORECASE | re.DOTALL)
CERTIFICATE_TAIL = re.compile(r"(\.(?:crl|crt|cer|p7[bc]))0.{0,8}$", re.IGNORECASE)
HOST_PATTERN = re.compile(
    r"(?=.*[a-z0-9])(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)*[a-z0-9_][a-z0-9_-]{0,62}\.?", re.IGNORECASE
)
NUMERIC_HOST = re.compile(r"0x[0-9a-f]{1,8}|\d{8,10}", re.IGNORECASE)
TLD_WITH_BINARY_TAIL = re.compile(r"(\.(?:com|net|org|edu|gov|be))0.{0,2}$", re.IGNORECASE)
EXECUTABLE_PATH = re.compile(
    r"\.(?:exe|dll|scr|ps1|psm1|hta|vbs|vbe|jse|wsf|bat|cmd|msi|lnk|sct|cpl|jar|elf|sh)$", re.IGNORECASE
)

IP_PATTERN = re.compile(
    rb"(?<!\d)(?<!\d\.)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?!\.?\d)"
)
VERSION_LABEL = re.compile(rb"(?:version|ver|\bv|release|build|revision|assembly[a-z]*)[\s\x00\"'=:>(]{0,12}[a-z]?$")
ADDRESS_LABEL = re.compile(
    rb"(?:\bip|ipv4|address|addr|host|server|connect|ping|proxy|gateway|dns|c2|callback|remote|lhost|rhost|socket|tcp|udp|@)[\s\x00\"'=:>(,/]{0,12}$"
)
PORT_SUFFIX = re.compile(rb"[:/][0-9]{1,5}(?![\d.])")
DER_STRING_TAGS = frozenset({0x0C, 0x16, 0x80, 0x86})
URL_DELIMITER = re.compile(rb"[\s\x00\"'<>|\\^`{}]")

WELL_KNOWN_HOSTS = frozenset(
    {
        "schemas.microsoft.com",
        "schemas.xmlsoap.org",
        "schemas.openxmlformats.org",
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "json-schema.org",
        "schema.org",
        "purl.org",
        "ns.adobe.com",
        "xmlns.com",
        "xml.org",
        "relaxng.org",
        "docs.oasis-open.org",
        "java.sun.com",
        "www.iec.ch",
        "crl.microsoft.com",
        "mscrl.microsoft.com",
        "oneocsp.microsoft.com",
        "ocsp.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
        "cacerts.digicert.com",
        "ocsp.verisign.com",
        "crl.verisign.com",
        "csc3-2010-crl.verisign.com",
        "ocsp.thawte.com",
        "crl.thawte.com",
        "ts-ocsp.ws.symantec.com",
        "ts-crl.ws.symantec.com",
        "ts-aia.ws.symantec.com",
        "sv.symcb.com",
        "sf.symcb.com",
        "ocsp.globalsign.com",
        "ocsp2.globalsign.com",
        "crl.globalsign.com",
        "crl.globalsign.net",
        "secure.globalsign.com",
        "ocsp.sectigo.com",
        "crl.sectigo.com",
        "crt.sectigo.com",
        "ocsp.comodoca.com",
        "crl.comodoca.com",
        "crt.comodoca.com",
        "ocsp.usertrust.com",
        "crl.usertrust.com",
        "crt.usertrust.com",
        "crl.entrust.net",
        "ocsp.entrust.net",
        "aia.entrust.net",
        "ocsp.godaddy.com",
        "crl.godaddy.com",
        "certificates.godaddy.com",
        "x1.c.lencr.org",
        "r3.o.lencr.org",
    }
)
WELL_KNOWN_PATHS = (
    ("www.microsoft.com", ("/pki/", "/pkiops/", "/schemas/")),
    ("www.digicert.com", ("/cps", "/ssl-cps-repository")),
    ("www.verisign.com", ("/rpa", "/cps")),
    ("www.globalsign.com", ("/repository",)),
)


@dataclass
class Indicator:
    type: str
    value: str
    confidence: str
    context: str
    encoding: str
    host: str
    view_index: int
    position: int

    def as_dict(self) -> dict[str, str]:
        return {
            "type": self.type,
            "value": self.value,
            "confidence": self.confidence,
            "context": self.context,
            "encoding": self.encoding,
        }


@dataclass
class IndicatorSet:
    reported: list[Indicator]
    truncated: bool
    ignored_version_strings: int


def extract_indicators(views: list[View]) -> IndicatorSet:
    urls: dict[str, Indicator] = {}
    addresses: dict[str, Indicator] = {}
    versions: set[bytes] = set()
    for index, view in enumerate(views):
        if view.escapes_removed:
            continue
        _collect_urls(index, view, urls)
        _collect_addresses(index, view, addresses, versions)
    found = [*urls.values(), *addresses.values()]
    if len(found) <= MAX_IOCS:
        return IndicatorSet(found, False, len(versions))
    ranks = {"high": 0, "medium": 1, "low": 2}
    kept = {id(item) for item in _balanced(sorted(found, key=lambda item: ranks[item.confidence]))}
    return IndicatorSet([item for item in found if id(item) in kept], True, len(versions))


def _balanced(ranked: list[Indicator]) -> list[Indicator]:
    address_share = MAX_IOCS // 4
    addresses = [item for item in ranked if item.type == "ip"]
    urls = [item for item in ranked if item.type == "url"]
    reserved = addresses[: max(address_share, MAX_IOCS - len(urls))]
    return [*reserved, *urls[: MAX_IOCS - len(reserved)]]


def _collect_urls(view_index: int, view: View, urls: dict[str, Indicator]) -> None:
    seen: set[bytes] = set()
    regions = regions_near(view.lowered, (b"://",), MAX_IOC_LENGTH)
    for match in (match for region in regions for match in scan(URL_PATTERN, view.lowered, *region)):
        start, end = match.span()
        end = _der_string_end(view.original, start, end)
        raw = view.original[start:end]
        if raw in seen:
            continue
        seen.add(raw)
        for part in JOINED_URL_BOUNDARY.split(raw):
            value = tidy_url(part.decode("latin-1"))
            host = url_host(value)
            if host is None or value in urls:
                continue
            confidence, context = _url_context(value, host)
            urls[value] = Indicator("url", value, confidence, context, view.encoding, host, view_index, start)
        if len(urls) >= MAX_IOC_CANDIDATES or len(seen) >= MAX_DISTINCT_URL_TEXTS:
            return


def _der_string_end(data: bytes, start: int, end: int) -> int:
    if start < 2 or data[start - 2] not in DER_STRING_TAGS or not 10 <= data[start - 1] < 128:
        return end
    return min(end, start + data[start - 1])


def tidy_url(value: str) -> str:
    value = HTML_ENTITY_TAIL.sub("", value[:MAX_IOC_LENGTH]).replace("&amp;", "&")
    value = CERTIFICATE_TAIL.sub(r"\1", value)
    scheme, _, rest = value.partition("://")
    authority, slash, path = rest.partition("/")
    if not slash:
        authority = TLD_WITH_BINARY_TAIL.sub(r"\1", authority)
    value = f"{scheme}://{authority}{slash}{path}"
    extra_closers = {")": value.count(")") - value.count("("), "]": value.count("]") - value.count("[")}
    end = len(value)
    while end:
        last = value[end - 1]
        if last in extra_closers and extra_closers[last] > 0:
            extra_closers[last] -= 1
        elif last not in ".,;:!?*$&~":
            break
        end -= 1
    return value[:end]


def url_host(value: str) -> str | None:
    authority = re.split(r"[/?#]", value.partition("://")[2], maxsplit=1)[0]
    host = authority.rpartition("@")[2]
    if host.startswith("["):
        try:
            return str(ipaddress.IPv6Address(host[1:].partition("]")[0]))
        except ValueError:
            return None
    host = host.partition(":")[0].lower().rstrip(".")
    if NUMERIC_HOST.fullmatch(host):
        number = int(host, 16 if host.startswith("0x") else 10)
        return str(ipaddress.IPv4Address(number)) if number < 2**32 else None
    return host if HOST_PATTERN.fullmatch(host) else None


def _url_context(value: str, host: str) -> tuple[str, str]:
    address = _parse_ip(host)
    if address is not None:
        return ("high", "public_ip_host") if address.is_global else ("low", "private_or_reserved_ip_host")
    path = "/" + value.partition("://")[2].partition("/")[2].lower()
    if host in WELL_KNOWN_HOSTS or any(
        host == known and path.startswith(prefixes) for known, prefixes in WELL_KNOWN_PATHS
    ):
        return "low", "well_known_reference"
    if host == "localhost" or "." not in host:
        return "low", "local_name"
    return "high", "public_name"


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def points_to_executable(value: str) -> bool:
    path = re.split(r"[?#]", value.partition("://")[2], maxsplit=1)[0]
    return "/" in path and EXECUTABLE_PATH.search(path) is not None


def _collect_addresses(view_index: int, view: View, addresses: dict[str, Indicator], versions: set[bytes]) -> None:
    ranks = {"high": 0, "medium": 1, "low": 2}
    data = view.lowered
    checks: dict[bytes, int] = {}
    for match in scan(IP_PATTERN, data):
        raw = match.group(0)
        checks[raw] = checks.get(raw, 0) + 1
        if checks[raw] > 16 or _inside_url(data, match.start()):
            continue
        before = data[max(0, match.start() - 24) : match.start()]
        after = data[match.end() : match.end() + 8]
        confidence, context = _address_context(raw, before, after)
        if context == "version_string":
            if len(versions) < MAX_IOC_CANDIDATES:
                versions.add(raw)
            continue
        value = raw.decode("ascii")
        previous = addresses.get(value)
        if previous is None:
            addresses[value] = Indicator(
                "ip", value, confidence, context, view.encoding, value, view_index, match.start()
            )
        elif ranks[confidence] < ranks[previous.confidence]:
            previous.confidence, previous.context = confidence, context
        if len(checks) >= MAX_IOC_CANDIDATES:
            return


def _inside_url(data: bytes, start: int) -> bool:
    low = max(0, start - 512)
    scheme = data.rfind(b"://", low, start)
    return scheme >= 0 and URL_DELIMITER.search(data, scheme, start) is None


def _address_context(raw: bytes, before: bytes, after: bytes) -> tuple[str, str]:
    octets = [int(part) for part in raw.split(b".")]
    address = ipaddress.IPv4Address(".".join(map(str, octets)))
    small = (octets[0] <= 30 and max(octets) < 100) or (octets[0] <= 2 and octets[1] < 40)
    if VERSION_LABEL.search(before) and not ADDRESS_LABEL.search(before):
        return (
            ("low", "version_string") if small or octets[1:] == [0, 0, 0] else ("low", "ambiguous_version_or_address")
        )
    if not address.is_global or address.is_multicast:
        return "low", "private_or_reserved"
    if ADDRESS_LABEL.search(before) or PORT_SUFFIX.match(after):
        return "high", "public"
    if small or octets[3] == 0 or before[-1:].isalpha() or after[:1].isalpha():
        return "low", "ambiguous_version_or_address"
    return "medium", "public"
