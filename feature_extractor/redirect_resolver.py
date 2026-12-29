"""SSRF-protected URL shortener and redirect chain resolver."""

import base64
import ipaddress
import math
import re
import socket
import urllib.error
import urllib.request
from typing import Optional
from urllib.parse import parse_qsl, unquote, urljoin, urlparse

from feature_extractor.constants import KNOWN_SHORTENERS

REDIRECT_PARAM_NAMES: frozenset[str] = frozenset({
    "url", "redirect", "redirect_url", "redirect_uri", "dest", "destination",
    "target", "link", "next", "return", "return_url", "goto", "continue", "u", "q",
})

_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\']?\d+\s*;\s*url=([^"\'>\s]+)',
    re.IGNORECASE,
)
_JS_LOC_RE = re.compile(
    r'(?:window\.location(?:\.href)?|location\.replace)\s*(?:=|\()\s*["\'](https?://[^"\']+)["\']',
    re.IGNORECASE,
)


_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_CGNAT_PREFIX = ipaddress.IPv4Network("100.64.0.0/10")


def is_public_ip_address(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IPv4/IPv6 address."""
    clean = ip_str.strip("[]").split("%")[0]
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 (::ffff:x.x.x.x) and RFC 6052 NAT64 (64:ff9b::/96)
    # BEFORE checking is_private/is_reserved, because Python flags NAT64 as non-global.
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return is_public_ip_address(str(ip_obj.ipv4_mapped))
        if ip_obj in _NAT64_WELL_KNOWN_PREFIX:
            embedded_ipv4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return is_public_ip_address(str(embedded_ipv4))

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_PREFIX:
        return False

    return True


def is_public_host(hostname: str) -> tuple[bool, Optional[str]]:
    """
    Validate that hostname resolves exclusively to public IP addresses.
    Returns (allowed, reason_if_blocked_or_failed).
    """
    if not hostname:
        return False, "Empty hostname"
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        if not is_public_ip_address(clean):
            return False, f"Blocked non-public IP: {clean}"
        return True, None
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(clean, None)
    except (socket.gaierror, ValueError) as exc:
        return False, f"DNS resolution failed: {exc}"

    if not addr_info:
        return False, "DNS returned no addresses"

    for entry in addr_info:
        ip_str = entry[4][0]
        if not is_public_ip_address(ip_str):
            return False, f"Blocked non-public resolved IP: {ip_str}"
    return True, None


def is_shortener_host(hostname: str) -> bool:
    """Return True if hostname (with optional www.) is a known URL shortener."""
    host = hostname.lower().removeprefix("www.")
    if host in KNOWN_SHORTENERS:
        return True
    return any(host.endswith(f".{s}") for s in KNOWN_SHORTENERS)


def extract_embedded_redirect_target(url: str) -> Optional[str]:
    """Extract an HTTP(S) target URL embedded in redirect query parameters (raw, %XX, or Base64)."""
    with_scheme = url if "://" in url else f"http://{url}"
    try:
        parsed = urlparse(with_scheme)
        for key, val in parse_qsl(parsed.query, keep_blank_values=False):
            if key.lower() not in REDIRECT_PARAM_NAMES:
                continue
            trimmed = val.strip()
            if re.match(r"^https?://", trimmed, re.IGNORECASE):
                return trimmed
            decoded = unquote(trimmed).strip()
            if re.match(r"^https?://", decoded, re.IGNORECASE):
                return decoded
            if len(decoded) >= 12 and re.match(r"^[A-Za-z0-9+/=_-]+$", decoded):
                try:
                    padded = decoded + "=" * ((4 - len(decoded) % 4) % 4)
                    b64 = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="ignore").strip()
                    if re.match(r"^https?://", b64, re.IGNORECASE):
                        return b64
                except Exception:
                    pass
    except Exception:
        pass
    return None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_redirect_chain(
    raw_url: str,
    max_hops: int = 8,
    timeout: float = 4.0,
    resolve_all: bool = False,
) -> dict:
    """
    Safely trace HTTP redirects (301/302/303/307/308) and static 8KB HTML meta-refresh /
    JS location redirects with SSRF protection and zero script execution.
    """
    stripped = (raw_url or "").strip()
    start_url = stripped if "://" in stripped else f"http://{stripped}"
    parsed_start = urlparse(start_url)
    start_host = (parsed_start.hostname or "").lower()

    if parsed_start.scheme.lower() not in ("http", "https"):
        return {
            "redirect_status": "blocked_security",
            "original_url": start_url,
            "final_url": start_url,
            "hop_count": None,
            "cross_domain_redirects": None,
            "protocol_downgrade": None,
            "chain": [],
            "error": f"Unsupported scheme: {parsed_start.scheme}",
        }

    is_shortener = is_shortener_host(start_host)
    embedded = extract_embedded_redirect_target(start_url)
    if not resolve_all and not is_shortener and embedded is None:
        return {
            "redirect_status": "not_applicable",
            "original_url": start_url,
            "final_url": start_url,
            "hop_count": 0,
            "cross_domain_redirects": 0,
            "protocol_downgrade": False,
            "chain": [{"hop": 0, "url": start_url, "hostname": start_host, "protocol": parsed_start.scheme.lower(), "status_code": None}],
            "error": None,
        }

    chain = [{
        "hop": 0,
        "url": start_url,
        "hostname": start_host,
        "protocol": parsed_start.scheme.lower(),
        "status_code": None,
    }]
    opener = urllib.request.build_opener(_NoRedirectHandler())
    current_url = start_url
    visited = {start_url}
    resolved_any = False
    error_msg: Optional[str] = None
    blocked_security = False
    failed_network = False

    for hop_idx in range(1, max_hops + 1):
        parsed_curr = urlparse(current_url)
        curr_host = (parsed_curr.hostname or "").lower()
        if parsed_curr.scheme.lower() not in ("http", "https"):
            blocked_security = True
            error_msg = f"Blocked scheme in redirect: {parsed_curr.scheme}"
            break

        allowed, reason = is_public_host(curr_host)
        if not allowed:
            if reason and reason.startswith("Blocked"):
                blocked_security = True
            else:
                failed_network = True
            error_msg = reason
            break

        next_url: Optional[str] = None
        status_code: Optional[int] = None

        for method in ("HEAD", "GET"):
            req = urllib.request.Request(
                current_url,
                method=method,
                headers={"User-Agent": "Mozilla/5.0 (compatible; MobiURLGuard/1.0)"},
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    status_code = resp.getcode()
                    loc = resp.headers.get("Location")
                    if loc and 300 <= status_code < 400:
                        next_url = urljoin(current_url, loc.strip())
                        break
                    if method == "HEAD" and status_code == 200:
                        continue
                    if method == "GET" and status_code == 200:
                        body_chunk = resp.read(8192).decode("utf-8", errors="ignore")
                        meta_match = _META_REFRESH_RE.search(body_chunk)
                        if meta_match:
                            next_url = urljoin(current_url, meta_match.group(1).strip())
                        else:
                            js_match = _JS_LOC_RE.search(body_chunk)
                            if js_match:
                                next_url = urljoin(current_url, js_match.group(1).strip())
                    break
            except urllib.error.HTTPError as http_err:
                status_code = http_err.code
                loc = http_err.headers.get("Location") if http_err.headers else None
                if status_code in (301, 302, 303, 307, 308) and loc:
                    next_url = urljoin(current_url, loc.strip())
                    break
                if method == "HEAD" and status_code in (403, 405, 501):
                    continue
                failed_network = True
                error_msg = f"HTTP {status_code}"
                break
            except Exception as exc:
                if method == "HEAD":
                    continue
                failed_network = True
                error_msg = str(exc)
                break

        chain[-1]["status_code"] = status_code
        if not next_url or next_url in visited:
            if status_code is not None and 200 <= status_code < 400 and len(chain) > 1:
                resolved_any = True
            break

        visited.add(next_url)
        parsed_next = urlparse(next_url)
        chain.append({
            "hop": hop_idx,
            "url": next_url,
            "hostname": (parsed_next.hostname or "").lower(),
            "protocol": (parsed_next.scheme or "http").lower(),
            "status_code": None,
        })
        current_url = next_url
        resolved_any = True

    if blocked_security:
        status = "blocked_security"
    elif failed_network and not resolved_any:
        status = "failed"
    elif resolved_any or (not failed_network and error_msg is None):
        status = "resolved"
    else:
        status = "failed"

    if status != "resolved":
        return {
            "redirect_status": status,
            "original_url": start_url,
            "final_url": chain[-1]["url"],
            "hop_count": None,
            "cross_domain_redirects": None,
            "protocol_downgrade": None,
            "chain": chain,
            "error": error_msg,
        }

    distinct_hosts = {c["hostname"] for c in chain if c["hostname"]}
    seen_https = False
    protocol_downgrade = False
    for step in chain:
        if step["protocol"] == "https":
            seen_https = True
        elif seen_https and step["protocol"] == "http":
            protocol_downgrade = True

    return {
        "redirect_status": "resolved",
        "original_url": start_url,
        "final_url": chain[-1]["url"],
        "hop_count": max(0, len(chain) - 1),
        "cross_domain_redirects": max(0, len(distinct_hosts) - 1),
        "protocol_downgrade": protocol_downgrade,
        "chain": chain,
        "error": error_msg,
    }
