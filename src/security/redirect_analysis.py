from urllib.parse import parse_qsl, unquote, urlparse

from feature_extractor.constants import KNOWN_SHORTENERS
from feature_extractor.normalizer import canonicalize_url_for_comparison
from feature_extractor.redirect_resolver import (
    REDIRECT_PARAM_NAMES,
    extract_embedded_redirect_target,
    is_public_host,
    is_shortener_host,
    resolve_redirect_chain as _resolve_redirect_chain_core,
)


def _is_public_ip_for_host(hostname: str) -> bool:
    """Resolve hostname and verify all IPs are public (SSRF protection)."""
    allowed, _ = is_public_host(hostname)
    return allowed


def _try_extract_embedded_url(value: str) -> str | None:
    """Decode percent-encoded or base64-encoded embedded URLs from redirect query params."""
    return extract_embedded_redirect_target(f"http://placeholder/?url={value}")


def analyze_redirect_risk_offline(url: str) -> dict:
    """
    Offline analysis of redirect risks: detects known URL shorteners,
    suspicious open redirect parameters, Base64/percent-encoded destination URLs,
    and cross-domain forwarding patterns without sending network requests.
    """
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hostname = (parsed.hostname or "").lower()
    is_shortener = is_shortener_host(hostname)

    found_params = []
    embedded_urls = []
    embedded_target = extract_embedded_redirect_target(url)

    for k, v in parse_qsl(parsed.query, keep_blank_values=False):
        if k.lower() in REDIRECT_PARAM_NAMES:
            candidate = extract_embedded_redirect_target(f"http://placeholder/?{k}={v}")
            if candidate or k.lower() != "q":
                found_params.append(k)
                target_val = candidate or unquote(v)
                embedded_urls.append(target_val)
                if embedded_target is None:
                    embedded_target = target_val

    has_redirect_lure = len(found_params) > 0

    return {
        "is_shortener": is_shortener,
        "is_known_shortener": is_shortener,
        "has_redirect_parameters": has_redirect_lure,
        "has_redirect_param": has_redirect_lure,
        "redirect_parameters_found": found_params,
        "potential_embedded_target": embedded_target,
        "embedded_urls": embedded_urls,
        "risk_explanation": (
            "URL uses a known link shortener which masks the final destination." if is_shortener
            else ("URL contains potential open-redirect parameters." if has_redirect_lure
            else "No suspicious redirect parameters identified in URL structure.")
        ),
    }


def resolve_redirect_chain(url: str, max_hops: int = 8, timeout: float = 4.0) -> dict:
    """Safely trace HTTP redirects via `feature_extractor.redirect_resolver`."""
    res = _resolve_redirect_chain_core(url, max_hops=max_hops, timeout=timeout)
    status = res.get("redirect_status", "failed")
    hop_count = res.get("hop_count") or 0
    final_url = res.get("final_url") or res.get("original_url")
    start_url = res.get("original_url")
    resolved_ok = status == "resolved" and (final_url != start_url or hop_count > 0)

    return {
        **res,
        "resolved_successfully": resolved_ok,
        "hop_count": hop_count,
        "cross_domain_redirects": res.get("cross_domain_redirects") or 0,
        "protocol_downgrade": bool(res.get("protocol_downgrade")),
        "redirect_chain": res.get("chain", []),
        "resolution_error": res.get("error"),
    }
