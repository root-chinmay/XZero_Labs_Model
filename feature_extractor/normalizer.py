"""Deterministic URL normalization, parsing, and domain/TLD extraction."""

import ipaddress
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

TRACKING_QUERY_PARAMS: frozenset[str] = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "utm_id", "fbclid", "gclid", "mc_cid", "mc_eid", "si", "_hsenc", "_hsmi",
    "ref_src", "ref_url",
})

# Common multi-part public suffixes for Dataset.csv-compatible dom/tld splitting.
MULTI_PART_TLDS: frozenset[str] = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "me.uk",
    "edu.au", "com.au", "org.au", "gov.au", "net.au", "asn.au",
    "co.in", "org.in", "ac.in", "gov.in", "net.in", "edu.in", "res.in",
    "co.jp", "ac.jp", "or.jp", "ne.jp", "go.jp", "ed.jp", "ad.jp",
    "com.br", "org.br", "gov.br", "net.br", "edu.br",
    "co.za", "org.za", "gov.za", "ac.za", "net.za",
    "co.kr", "or.kr", "ac.kr", "go.kr", "ne.kr",
    "com.cn", "edu.cn", "gov.cn", "org.cn", "net.cn",
    "com.mx", "edu.mx", "gob.mx", "org.mx",
    "com.tr", "edu.tr", "gov.tr", "org.tr",
    "com.tw", "edu.tw", "gov.tw", "org.tw",
    "co.nz", "ac.nz", "org.nz", "govt.nz",
    "co.id", "ac.id", "go.id", "or.id", "web.id",
    "com.sg", "edu.sg", "gov.sg", "org.sg",
    "com.hk", "edu.hk", "gov.hk", "org.hk",
    "com.ar", "com.pl", "eu.org", "co.il", "ac.il", "gov.il",
})


@dataclass(frozen=True)
class ParsedURL:
    extraction_url: str
    scheme: str
    netloc: str
    hostname: str
    port: Optional[int]
    username: Optional[str]
    path: str
    query: str
    fragment: str


def normalize_for_extraction(raw_url: str) -> str:
    """
    Deterministic normalization for feature extraction:
    1. Trim surrounding whitespace.
    2. Prepend http:// if scheme (://) is missing.
    3. Preserve trailing slashes.
    """
    if not isinstance(raw_url, str):
        return ""
    stripped = raw_url.strip()
    if not stripped:
        return ""
    if "://" not in stripped:
        return f"http://{stripped}"
    return stripped


def canonicalize_url_for_comparison(url: str) -> str:
    """
    Canonicalize a URL for comparison/metadata (matches redirect_analysis.py):
    - Lowercases scheme and hostname.
    - Strips default ports (:80 for http, :443 for https) and fragments.
    - Normalizes root '/' path to ''.
    - Removes known tracking query parameters.
    """
    raw = (url or "").strip()
    if not raw:
        return ""
    with_scheme = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlparse(with_scheme)
        scheme = (parsed.scheme or "http").lower()
        host = (parsed.hostname or "").lower()
        if not host:
            return raw

        try:
            port = parsed.port
        except ValueError:
            port = None

        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            netloc = host
        elif port:
            netloc = f"{host}:{port}"
        else:
            netloc = host

        if parsed.username:
            auth = parsed.username + (f":{parsed.password}" if parsed.password else "")
            netloc = f"{auth}@{netloc}"

        path = "" if parsed.path == "/" else (parsed.path or "")
        kept_params = [
            (k, v)
            for k, v in parse_qsl(parsed.query, keep_blank_values=True)
            if k.lower() not in TRACKING_QUERY_PARAMS
        ]
        query = urlencode(kept_params, doseq=True)
        return urlunparse((scheme, netloc, path, parsed.params, query, ""))
    except Exception:
        return raw


def parse_url_parts(extraction_url: str) -> ParsedURL:
    """Safely parse an extraction URL into normalized components."""
    try:
        parsed = urlparse(extraction_url)
        try:
            port = parsed.port
        except ValueError:
            port = None
        return ParsedURL(
            extraction_url=extraction_url,
            scheme=(parsed.scheme or "http").lower(),
            netloc=parsed.netloc or "",
            hostname=(parsed.hostname or "").lower(),
            port=port,
            username=parsed.username,
            path=parsed.path or "",
            query=parsed.query or "",
            fragment=parsed.fragment or "",
        )
    except Exception:
        host_guess = extraction_url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].lower()
        return ParsedURL(
            extraction_url=extraction_url,
            scheme="http",
            netloc=host_guess,
            hostname=host_guess,
            port=None,
            username=None,
            path="",
            query="",
            fragment="",
        )


def is_ip_host(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4 or IPv6 address (with optional :port)."""
    if not hostname:
        return False
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        if ":" in clean and clean.count(":") == 1:
            host_only = clean.split(":", 1)[0]
            try:
                ipaddress.ip_address(host_only)
                return True
            except ValueError:
                return False
        return False


def extract_domain_and_tld(hostname: str) -> tuple[str, str]:
    """
    Extract (registered_domain, public_suffix_tld) from a lowercase hostname.
    Example: 'www.rmit.edu.au' -> ('rmit.edu.au', 'edu.au').
    """
    if not hostname:
        return "", ""
    clean = hostname.strip(".").lower()
    if is_ip_host(clean):
        return clean, ""
    labels = [lbl for lbl in clean.split(".") if lbl]
    if not labels:
        return "", ""
    if len(labels) == 1:
        return labels[0], ""
    if len(labels) >= 3:
        two_part = f"{labels[-2]}.{labels[-1]}"
        if two_part in MULTI_PART_TLDS:
            dom = f"{labels[-3]}.{two_part}"
            return dom, two_part
    return f"{labels[-2]}.{labels[-1]}", labels[-1]
