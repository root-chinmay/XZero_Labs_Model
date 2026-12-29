from feature_extractor.constants import (
    ABUSED_DYNAMIC_OR_FREE_HOSTS,
    ABUSED_PAAS_HOSTING_SUFFIXES,
    HIGH_RISK_PAAS_SUFFIXES,
    KNOWN_SHORTENERS,
    SUSPICIOUS_TLDS,
)
from feature_extractor.normalizer import (
    extract_domain_and_tld,
    is_ip_host,
    normalize_for_extraction,
    parse_url_parts,
)
from feature_extractor.redirect_resolver import is_shortener_host

_EMBEDDED_DOMAIN_EXTS = (".com", ".net", ".org", ".xyz", ".top")


def is_ip_address(hostname: str) -> bool:
    """Check if hostname is a raw IPv4 or IPv6 address."""
    return is_ip_host(hostname)


def extract_domain_features(url: str) -> dict:
    """Extract domain-level structural and reputational indicators via feature_extractor."""
    extraction_url = normalize_for_extraction(url or "")
    parsed = parse_url_parts(extraction_url)
    hostname = parsed.hostname

    ip_host = 1 if is_ip_host(hostname) else 0
    is_shortener = 1 if is_shortener_host(hostname) else 0

    labels = hostname.split(".") if hostname else []
    num_subdomains = max(0, len(labels) - 2) if len(labels) >= 2 else 0
    _, pub_tld = extract_domain_and_tld(hostname)
    tld = labels[-1] if labels else ""
    is_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0

    path_lower = parsed.path.lower()
    embedded_domain = 1 if any(ext in path_lower for ext in _EMBEDDED_DOMAIN_EXTS) else 0

    is_abused_dynamic_host = 1 if any(
        hostname == d or hostname.endswith(f".{d}") for d in ABUSED_DYNAMIC_OR_FREE_HOSTS
    ) else 0
    is_abused_paas_host = 1 if any(
        hostname == d or hostname.endswith(f".{d}") for d in ABUSED_PAAS_HOSTING_SUFFIXES
    ) else 0
    is_high_risk_paas = 1 if any(
        hostname == d or hostname.endswith(f".{d}") for d in HIGH_RISK_PAAS_SUFFIXES
    ) else 0

    return {
        "hostname_length": len(hostname),
        "is_ip_address": ip_host,
        "is_known_shortener": is_shortener,
        "num_subdomains": num_subdomains,
        "is_suspicious_tld": is_suspicious_tld,
        "has_embedded_domain_in_path": embedded_domain,
        "is_abused_dynamic_host": is_abused_dynamic_host,
        "is_abused_paas_host": is_abused_paas_host,
        "is_high_risk_paas": is_high_risk_paas,
        "tld": pub_tld or tld,
        "hostname": hostname,
    }
