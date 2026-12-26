"""
MalSight :: Component 12 - IOC extraction and defanging.

Pulls indicators out of recovered strings and dynamic telemetry, filters the
noise, and produces both a raw value (for machine pivoting, MISP export, EDR
search) and a defanged value (for rendering anywhere a human might click).

Two things make the difference between an IOC list a SOC can use and one it
ignores:

**Allow-listing.**  Every Windows binary contains ``microsoft.com``,
``schemas.xmlsoap.org`` and ``127.0.0.1``.  Emitting those as indicators
trains analysts to ignore the list.  Known-benign values are still recorded,
but flagged ``known_benign`` and excluded from the actionable set.

**Defanging.**  A report is read in a browser, an email client, a ticketing
system.  A live URL in that context is one mis-click from an infection, so
anything rendered to a human goes through :func:`defang`.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------
_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\\x00-\x1f]{4,2048}", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.IGNORECASE
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
_REGISTRY_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\[\w\\ .$-]{3,200}"
    r"|\bSOFTWARE\\(?:Microsoft\\)?[\w\\ .$-]{3,200}"
    r"|\bSYSTEM\\CurrentControlSet\\[\w\\ .$-]{3,200}",
    re.IGNORECASE,
)
_FILEPATH_RE = re.compile(
    r"\b[A-Za-z]:\\(?:[\w .$()-]+\\){0,8}[\w .$()-]+\.[A-Za-z0-9]{1,6}\b"
    r"|%(?:APPDATA|LOCALAPPDATA|TEMP|PROGRAMDATA|USERPROFILE|SYSTEMROOT|WINDIR)%"
    r"\\[\w\\ .$-]{2,180}",
    re.IGNORECASE,
)
_MUTEX_RE = re.compile(r"\b(?:Global|Local)\\[\w.{}-]{3,120}")
_BITCOIN_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_ETHEREUM_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)
_USER_AGENT_RE = re.compile(r"\b(?:Mozilla/\d\.\d|curl/\d|python-requests/\d)[^\r\n\"']{0,180}")

# --------------------------------------------------------------------------
# Allow-lists
# --------------------------------------------------------------------------
_BENIGN_DOMAIN_SUFFIXES = (
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com",
    "msftconnecttest.com", "live.com", "office.com", "msn.com", "bing.com",
    "w3.org", "xmlsoap.org", "oasis-open.org", "openxmlformats.org",
    "verisign.com", "digicert.com", "globalsign.com", "sectigo.com",
    "entrust.net", "symcb.com", "symcd.com", "thawte.com", "geotrust.com",
    "comodoca.com", "usertrust.com", "certum.pl", "letsencrypt.org",
    "mozilla.org", "python.org", "gnu.org", "openssl.org", "sourceforge.net",
    "schemas.android.com", "apache.org", "googleapis.com", "gstatic.com",
    "intel.com", "amd.com", "nvidia.com", "adobe.com", "oracle.com",
    "java.com", "sun.com", "icann.org", "iana.org", "example.com",
    # Go toolchain metadata compiled into every Go binary.
    "go.dev", "golang.org",
)

_BENIGN_DOMAIN_EXACT = {"localhost", "localhost.localdomain"}

# Real TLDs, as an ALLOW-list rather than a deny-list.
#
# A deny-list of known-bad suffixes does not work here. Binaries are full of
# dotted identifiers that are not domains - "WINSPOOL.DRV", "notepad.cpp",
# "Windows.Storage.StorageFile", "Microsoft.Notepad" - and the set of such
# identifiers is unbounded, so any deny-list leaks. Requiring the final label
# to be an actual TLD inverts the problem and is exact: a .NET namespace or a
# source filename simply does not end in a registered TLD.
_VALID_TLDS = frozenset("""
com org net int edu gov mil arpa info biz name pro coop aero museum jobs
mobi travel cat tel asia xxx post geo
io co me tv cc ws fm am ly sh gg to gl st nu si is ac ad ae af ag ai al
ar at au az ba bd be bg bh br by ca ch cl cn cr cz de dk do dz ec ee eg
es eu fi fr ge gr hk hn hr hu id ie il im in iq ir it jp ke kr kw kz lb
lt lu lv ma md mk mt mx my ng nl no nz om pe ph pk pl pt qa ro rs ru sa
se sg sk sv th tn tr tw ua ug uk us uy uz ve vn za zm zw
xyz top site online shop club live life world today news blog app dev
cloud space website store tech digital network link click icu vip work
host press wiki design agency email systems solutions services center
monster buzz cyou rest fit run bar best win stream download loan men
party review science trade webcam accountant date faith cricket
onion test example
""".split())


def _tld_of(candidate: str) -> str:
    return candidate.lower().rstrip(".").rsplit(".", 1)[-1]

_BENIGN_PATH_PREFIXES = (
    "c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\program files",
    "c:\\program files (x86)", "c:\\windows\\winsxs", "c:\\windows\\assembly",
)


@dataclass
class Indicator:
    ioc_type: str
    value: str
    context: str = ""
    source_tool: str = ""
    source_component: str = "static"
    confidence: float = 0.5
    known_benign: bool = False

    def to_dict(self) -> dict:
        return {
            "type": self.ioc_type,
            "value": self.value,
            "defanged": defang(self.value, self.ioc_type),
            "context": self.context,
            "source_tool": self.source_tool,
            "source_component": self.source_component,
            "confidence": round(self.confidence, 3),
            "known_benign": self.known_benign,
        }


# --------------------------------------------------------------------------
def defang(value: str, ioc_type: str = "") -> str:
    """Render an indicator inert for display.

    Follows the convention SOC teams already read: ``hxxp``, ``[.]``, ``[@]``.
    """
    if not value:
        return ""
    out = value
    if ioc_type in ("", "url", "domain", "ipv4", "email", "onion") or "://" in out:
        out = re.sub(r"^http", "hxxp", out, flags=re.IGNORECASE)
        out = re.sub(r"^ftp", "fxp", out, flags=re.IGNORECASE)
        out = out.replace(".", "[.]")
        out = out.replace("@", "[@]")
        out = out.replace("://", "[://]")
    return out


def _is_benign_domain(domain: str) -> bool:
    lowered = domain.lower().rstrip(".")
    if lowered in _BENIGN_DOMAIN_EXACT:
        return True
    return any(lowered == suffix or lowered.endswith("." + suffix)
               for suffix in _BENIGN_DOMAIN_SUFFIXES)


def _plausible_domain(candidate: str) -> bool:
    """Is this dotted string actually a hostname?

    Three gates, each of which independently removes a class of false positive
    observed on real binaries:

    1. the final label must be a registered TLD (kills ``notepad.cpp``,
       ``WINSPOOL.DRV``, ``Microsoft.Notepad``);
    2. no label may be CamelCase (kills ``Windows.Storage.StorageFile`` and
       other .NET/WinRT namespace identifiers, which are never hostnames);
    3. basic length and shape sanity.
    """
    raw = candidate.rstrip(".")
    lowered = raw.lower()

    if len(lowered) < 4 or len(lowered) > 253:
        return False
    if _IPV4_RE.fullmatch(lowered):
        return False        # that is an address, handled separately
    if _tld_of(lowered) not in _VALID_TLDS:
        return False

    # Hostnames are case-insensitive and are written lowercase in practice.
    # Anything carrying capitals is a dotted *identifier* - "Application.Local",
    # "Windows.Storage.StorageFile" - not a host. This single rule removes the
    # whole class; the CamelCase check below only catches some of it.
    if raw != raw.lower():
        return False

    labels = raw.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
    return True


def _bare_domain_ok(candidate: str) -> bool:
    """A domain standing alone in a string - not inside a URL - needs a
    registrable name of three or more characters. Compressed and encrypted
    sections are random bytes, and runs like "g.lb", "6.by" and "d.ke" match
    the domain pattern with a real TLD by chance: a UPX-packed sample yielded
    three such "indicators". A genuine short domain is still extracted when
    it appears in a URL."""
    labels = candidate.lower().rstrip(".").split(".")
    if len(labels) < 2 or len(labels[-2]) < 3:
        return False
    # "panicking.rs", "readme.md", "install.sh": source and script file names
    # whose extension is also a country code. 155 of the 260 domains stored by
    # 25 Dec 2026 were Rust file names compiled into the samples. A real
    # two-label .rs / .md / .sh domain is still found in a URL or a DNS query.
    if len(labels) == 2 and labels[-1] in _FILE_EXTENSION_TLDS:
        return False
    # Qualified names from code - Go "runtime.link", "json.name", "quic.stream",
    # JavaScript "window.top" - end in words that are now gTLDs.
    return labels[0] not in _CODE_IDENTIFIERS


_FILE_EXTENSION_TLDS = frozenset({"rs", "md", "sh"})

# First labels that mark a dotted string as a code identifier, not a host:
# Go standard-library and common module packages, and script globals.
_CODE_IDENTIFIERS = frozenset("""
runtime atomic sync reflect syscall unicode utf8 utf16 strconv bytes strings errors
context crypto tls x509 math sort time fmt bufio base64 hex binary filepath regexp
http http2 http3 quic url mime json xml yaml log flag path template elliptic ecdsa
ed25519 rsa sha1 sha256 sha512 md5 aes cipher rand big heap list zlib gzip flate
embed unsafe internal cpu abi poll godebug slices maps iter netip textproto
window document console module exports self this navigator
""".split())


def _trim_der_tail(url: str) -> str:
    """Drop the stray bytes a certificate leaves on the end of a URL.

    Signed binaries embed their certificate chain, where each URL (OCSP, CRL,
    CA issuer) is followed directly by the next ASN.1 tag and length. Those
    bytes are often printable - ``0`` is the SEQUENCE tag - so string recovery
    yields ``http://ocsp.digicert.com0A``. The host then fails both the TLD
    check and the benign allow-list, and the signer's OCSP responder shows up
    as an indicator shared by every signed sample. When the host is not a
    domain but becomes one after dropping at most three trailing characters,
    the URL is cut there.
    """
    scheme, sep, rest = url.partition("://")
    if not sep or "/" in rest or ":" in rest:
        return url
    host = rest.lower()
    if _tld_of(host) in _VALID_TLDS:
        return url
    for cut in range(1, 4):
        if len(rest) - cut >= 4 and _plausible_domain(host[:-cut]):
            return "{0}://{1}".format(scheme, rest[:-cut])
    return url


def _looks_like_version(octets: list) -> bool:
    """Distinguish ``6.0.0.0`` (a version resource) from a real address.

    Version quads in PE resources are overwhelmingly small-leading with
    trailing zeros. Treating them as C2 indicators poisons an IOC list, so
    they are filtered rather than merely down-weighted.
    """
    if octets[0] == 0:
        return True
    # x.y.0.0 - a /16 network address is not an endpoint anyone beacons to.
    if octets[2] == 0 and octets[3] == 0:
        return True
    # Small leading octet with small trailing values: 1.2.3.4, 5.1.0.0, 10.0.0.1.
    if octets[0] <= 20 and all(o <= 20 for o in octets[1:]):
        return True
    return False


def _ip_category(value: str) -> tuple:
    """``(keep, benign, note)`` for an IPv4 literal."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False, False, "not a valid address"

    octets = [int(part) for part in value.split(".")]
    if _looks_like_version(octets):
        return False, False, "version-number shaped, not an address"

    if address.is_loopback:
        return True, True, "loopback"
    if address.is_private:
        return True, True, "RFC1918 private address"
    if address.is_multicast or address.is_reserved or address.is_unspecified:
        return True, True, "reserved or multicast"
    if address.is_link_local:
        return True, True, "link-local"
    return True, False, "routable public address"


# --------------------------------------------------------------------------
def extract_from_strings(values, *, source_tool: str = "floss",
                         source_component: str = "static") -> list:
    """Extract every indicator type from a list of recovered strings."""
    indicators: dict[tuple, Indicator] = {}

    def add(ioc_type: str, value: str, context: str, confidence: float,
            benign: bool = False) -> None:
        value = value.strip().rstrip(".,;:)\"'")
        if not value:
            return
        key = (ioc_type, value.lower())
        existing = indicators.get(key)
        if existing is None or confidence > existing.confidence:
            indicators[key] = Indicator(
                ioc_type=ioc_type, value=value, context=context,
                source_tool=source_tool, source_component=source_component,
                confidence=confidence, known_benign=benign,
            )

    blob = "\n".join(str(v) for v in values)

    # URLs first - they are unambiguous and also yield their host.
    for match in _URL_RE.findall(blob):
        match = _trim_der_tail(match)
        host = re.sub(r"^\w+://", "", match).split("/")[0].split(":")[0].lower()
        if "." not in host:        # "https://checkingMemory": a format string, not a host
            continue
        benign = _is_benign_domain(host)
        add("url", match[:2048], "URL recovered from strings", 0.85, benign)
        if _plausible_domain(host):
            add("domain", host, "Host component of a recovered URL", 0.8,
                _is_benign_domain(host))

    for match in _ONION_RE.findall(blob):
        add("onion", match, "Tor hidden service address - strong C2 indicator", 0.95)

    for match in _IPV4_RE.findall(blob):
        keep, benign, note = _ip_category(match)
        if keep:
            add("ipv4", match, "IPv4 literal ({0})".format(note),
                0.75 if not benign else 0.4, benign)

    for match in _DOMAIN_RE.findall(blob):
        if _plausible_domain(match) and _bare_domain_ok(match):
            add("domain", match, "Domain recovered from strings", 0.6,
                _is_benign_domain(match))

    for match in _EMAIL_RE.findall(blob):
        domain = match.split("@")[-1]
        add("email", match, "Email address recovered from strings", 0.7,
            _is_benign_domain(domain))

    for match in _REGISTRY_RE.findall(blob):
        confidence = 0.8 if re.search(r"CurrentVersion\\Run|Winlogon|Services",
                                      match, re.IGNORECASE) else 0.55
        add("registry", match[:400], "Registry path referenced by the sample", confidence)

    for match in _FILEPATH_RE.findall(blob):
        lowered = match.lower()
        benign = any(lowered.startswith(p) for p in _BENIGN_PATH_PREFIXES)
        add("filepath", match[:400], "Filesystem path referenced by the sample",
            0.5 if benign else 0.7, benign)

    for match in _MUTEX_RE.findall(blob):
        add("mutex", match, "Named mutex - a durable host-based IOC", 0.8)

    for match in _BITCOIN_RE.findall(blob):
        add("bitcoin", match, "Bitcoin address - ransomware or clipper indicator", 0.8)

    for match in _ETHEREUM_RE.findall(blob):
        add("ethereum", match, "Ethereum address - clipper indicator", 0.7)

    for match in _USER_AGENT_RE.findall(blob):
        add("user_agent", match[:300],
            "Hard-coded User-Agent - fingerprints the sample's traffic", 0.75)

    return sorted(
        indicators.values(),
        key=lambda i: (i.known_benign, -i.confidence, i.ioc_type),
    )


def extract_from_dynamic(events: list) -> list:
    """Indicators observed (or projected) during dynamic analysis.

    Dynamic indicators are more valuable than static ones - a destination the
    sample actually contacted beats one that merely appears in its strings -
    so they carry higher confidence, except when the backend was the simulator.
    """
    indicators: dict[tuple, Indicator] = {}

    for event in events:
        simulated = bool((event.get("detail") or {}).get("simulated"))
        base_confidence = 0.6 if simulated else 0.9
        component = "dynamic-simulated" if simulated else "dynamic"
        target = str(event.get("target", "")).strip()
        if not target or target.startswith("<"):
            continue
        category = event.get("category", "")
        operation = str(event.get("operation", ""))

        def add(ioc_type: str, value: str, context: str, confidence: float) -> None:
            key = (ioc_type, value.lower())
            if key not in indicators or indicators[key].confidence < confidence:
                indicators[key] = Indicator(
                    ioc_type=ioc_type, value=value, context=context,
                    source_tool=str(event.get("source", "dynamic")),
                    source_component=component, confidence=confidence,
                )

        if category == "network":
            if "DNS" in operation:
                if _plausible_domain(target):
                    add("domain", target, "Resolved during execution", base_confidence)
            elif "HTTP" in operation:
                add("url", target, "Requested during execution", base_confidence)
            else:
                host = target.split(":")[0]
                if _IPV4_RE.fullmatch(host):
                    keep, benign, _note = _ip_category(host)
                    if keep and not benign:
                        add("ipv4", host, "Contacted during execution", base_confidence)
                elif _plausible_domain(host):
                    add("domain", host, "Contacted during execution", base_confidence)
        elif category == "registry":
            add("registry", target[:400], "{0} during execution".format(operation),
                base_confidence)
        elif category == "file":
            path = target.split(" ")[0]
            if ":" in path or path.startswith("%"):
                add("filepath", path[:400], "{0} during execution".format(operation),
                    base_confidence)
        elif category == "process" and "Mutant" in operation:
            add("mutex", target, "Created during execution", base_confidence)

    return sorted(indicators.values(), key=lambda i: (-i.confidence, i.ioc_type))


def merge_indicators(*groups) -> list:
    """Merge indicator lists, keeping the highest-confidence copy of each."""
    merged: dict[tuple, Indicator] = {}
    for group in groups:
        for indicator in group:
            key = (indicator.ioc_type, indicator.value.lower())
            existing = merged.get(key)
            if existing is None or indicator.confidence > existing.confidence:
                merged[key] = indicator
    return sorted(merged.values(), key=lambda i: (i.known_benign, -i.confidence, i.ioc_type))


def actionable(indicators: list, *, min_confidence: float = 0.6) -> list:
    """The subset worth putting in front of a SOC analyst."""
    return [
        indicator for indicator in indicators
        if not indicator.known_benign and indicator.confidence >= min_confidence
    ]


def summarise(indicators: list) -> dict:
    by_type: dict[str, int] = {}
    for indicator in indicators:
        by_type[indicator.ioc_type] = by_type.get(indicator.ioc_type, 0) + 1
    useful = actionable(indicators)
    return {
        "total": len(indicators),
        "actionable": len(useful),
        "known_benign": sum(1 for i in indicators if i.known_benign),
        "by_type": by_type,
        "network_indicators": sum(
            1 for i in useful if i.ioc_type in ("url", "domain", "ipv4", "onion")
        ),
        "host_indicators": sum(
            1 for i in useful if i.ioc_type in ("registry", "filepath", "mutex")
        ),
    }
