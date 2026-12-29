"""URL expansion and expiration checker (pre-model gate) using `requests` without opening a browser."""

import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests

from feature_extractor.redirect_resolver import is_public_host

_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\']?\d+\s*;\s*url=([^"\'>\s]+)',
    re.IGNORECASE,
)
_JS_LOC_RE = re.compile(
    r'(?:window\.location(?:\.href)?|location\.replace)\s*(?:=|\()\s*["\'](https?://[^"\']+)["\']',
    re.IGNORECASE,
)
_EXPIRED_BODY_PATTERNS: tuple[str, ...] = (
    "link has expired",
    "this link has expired",
    "url has expired",
    "this url has expired",
    "link is no longer active",
    "link is expired",
    "page not found",
    "404 not found",
    "this short link is disabled",
    "this bitly link has been",
)
_EXPIRED_STATUS_CODES: frozenset[int] = frozenset({404, 410, 451})


@dataclass(frozen=True)
class URLStatusResult:
    original_url: str
    expanded_url: str
    url_status: str  # "active" | "expired" | "blocked_security"
    is_expired: bool
    should_pass_to_model: bool
    http_status: Optional[int]
    hop_count: int
    reason: str


def expand_and_check_url(
    raw_url: str,
    max_hops: int = 8,
    timeout: float = 4.0,
) -> URLStatusResult:
    """
    Expand a shortened/redirecting URL using `requests` (allow_redirects=False,
    zero browser/JS execution, SSRF-protected) and check whether it is active or expired
    before passing to the ML model.
    """
    stripped = (raw_url or "").strip()
    if not stripped:
        return URLStatusResult(
            original_url=raw_url,
            expanded_url="",
            url_status="expired",
            is_expired=True,
            should_pass_to_model=False,
            http_status=None,
            hop_count=0,
            reason="Empty URL",
        )

    start_url = stripped if "://" in stripped else f"https://{stripped}"
    parsed_start = urlparse(start_url)
    if parsed_start.scheme.lower() not in ("http", "https"):
        return URLStatusResult(
            original_url=stripped,
            expanded_url=start_url,
            url_status="blocked_security",
            is_expired=False,
            should_pass_to_model=False,
            http_status=None,
            hop_count=0,
            reason=f"Unsupported scheme: {parsed_start.scheme}",
        )

    current_url = start_url
    visited = {start_url}
    hop_count = 0
    last_status: Optional[int] = None
    headers = {"User-Agent": "Mozilla/5.0 (compatible; MobiURLGuard/1.0)"}

    with requests.Session() as session:
        for _ in range(max_hops):
            parsed_curr = urlparse(current_url)
            curr_host = (parsed_curr.hostname or "").lower()
            if parsed_curr.scheme.lower() not in ("http", "https"):
                return URLStatusResult(
                    original_url=stripped,
                    expanded_url=current_url,
                    url_status="blocked_security",
                    is_expired=False,
                    should_pass_to_model=False,
                    http_status=last_status,
                    hop_count=hop_count,
                    reason=f"Blocked redirect scheme: {parsed_curr.scheme}",
                )

            allowed, reason = is_public_host(curr_host)
            if not allowed:
                is_ssrf = bool(reason and reason.startswith("Blocked"))
                return URLStatusResult(
                    original_url=stripped,
                    expanded_url=current_url,
                    url_status="blocked_security" if is_ssrf else "expired",
                    is_expired=not is_ssrf,
                    should_pass_to_model=False,
                    http_status=last_status,
                    hop_count=hop_count,
                    reason=reason or "Unresolvable host",
                )

            next_url: Optional[str] = None
            body_snippet = ""

            for method in ("HEAD", "GET"):
                try:
                    resp = session.request(
                        method=method,
                        url=current_url,
                        allow_redirects=False,
                        timeout=timeout,
                        headers=headers,
                        stream=(method == "GET"),
                    )
                    last_status = resp.status_code
                    loc = resp.headers.get("Location")
                    if loc and 300 <= last_status < 400:
                        next_url = urljoin(current_url, loc.strip())
                        resp.close()
                        break

                    if method == "HEAD" and last_status in (200, 403, 404, 405, 501):
                        resp.close()
                        continue

                    if method == "GET":
                        raw_bytes = resp.raw.read(8192, decode_content=True) if resp.raw else b""
                        body_snippet = raw_bytes.decode("utf-8", errors="ignore").lower()
                        resp.close()
                        if last_status == 200:
                            meta_m = _META_REFRESH_RE.search(body_snippet)
                            if meta_m:
                                next_url = urljoin(current_url, meta_m.group(1).strip())
                            else:
                                js_m = _JS_LOC_RE.search(body_snippet)
                                if js_m:
                                    next_url = urljoin(current_url, js_m.group(1).strip())
                    else:
                        resp.close()
                    break
                except requests.RequestException as exc:
                    if method == "HEAD":
                        continue
                    return URLStatusResult(
                        original_url=stripped,
                        expanded_url=current_url,
                        url_status="expired",
                        is_expired=True,
                        should_pass_to_model=False,
                        http_status=last_status,
                        hop_count=hop_count,
                        reason=f"Connection/HTTP error: {exc}",
                    )

            if next_url and next_url not in visited:
                visited.add(next_url)
                current_url = next_url
                hop_count += 1
                continue

            # Final destination reached; determine active vs expired
            if last_status in _EXPIRED_STATUS_CODES:
                return URLStatusResult(
                    original_url=stripped,
                    expanded_url=current_url,
                    url_status="expired",
                    is_expired=True,
                    should_pass_to_model=False,
                    http_status=last_status,
                    hop_count=hop_count,
                    reason=f"HTTP {last_status} (expired/not found)",
                )

            if body_snippet and any(pat in body_snippet for pat in _EXPIRED_BODY_PATTERNS):
                return URLStatusResult(
                    original_url=stripped,
                    expanded_url=current_url,
                    url_status="expired",
                    is_expired=True,
                    should_pass_to_model=False,
                    http_status=last_status,
                    hop_count=hop_count,
                    reason="Soft-404 / expired link message detected",
                )

            return URLStatusResult(
                original_url=stripped,
                expanded_url=current_url,
                url_status="active",
                is_expired=False,
                should_pass_to_model=True,
                http_status=last_status,
                hop_count=hop_count,
                reason=f"HTTP {last_status} (active)",
            )

    return URLStatusResult(
        original_url=stripped,
        expanded_url=current_url,
        url_status="active",
        is_expired=False,
        should_pass_to_model=True,
        http_status=last_status,
        hop_count=hop_count,
        reason=f"Max hops ({max_hops}) reached (active)",
    )


def gate_url_before_model(raw_url: str, max_hops: int = 8, timeout: float = 4.0) -> dict:
    """
    Pre-model gate for standalone testing:
    Checks whether a URL is active or expired before passing its expanded URL to the model.
    If expired, returns label='expired' and skips model inference.
    """
    status_res = expand_and_check_url(raw_url, max_hops=max_hops, timeout=timeout)
    return {
        "original_url": status_res.original_url,
        "expanded_url": status_res.expanded_url,
        "url_status": status_res.url_status,
        "is_expired": status_res.is_expired,
        "should_pass_to_model": status_res.should_pass_to_model,
        "output_label": "expired" if status_res.is_expired else "ready_for_model",
        "http_status": status_res.http_status,
        "hop_count": status_res.hop_count,
        "reason": status_res.reason,
    }
