"""69-feature URL extractor combining 28 base + 41 extended/advanced/compat features."""

import re
from typing import Optional

from feature_extractor.base_features import extract_base_features
from feature_extractor.constants import (
    ABUSED_DYNAMIC_OR_FREE_HOSTS,
    ABUSED_PAAS_HOSTING_SUFFIXES,
    HIGH_RISK_PAAS_SUFFIXES,
    PHISHING_NGRAM_TOKENS,
    SUSPICIOUS_KEYWORDS,
    calculate_shannon_entropy,
)
from feature_extractor.normalizer import (
    canonicalize_url_for_comparison,
    extract_domain_and_tld,
    normalize_for_extraction,
    parse_url_parts,
)
from feature_extractor.redirect_resolver import is_shortener_host
from feature_extractor.schema import FEATURE_NAMES_69

_HEX_BLOB_RE = re.compile(r"[0-9a-f]{24,}", re.IGNORECASE)
_B64_BLOB_RE = re.compile(r"(eyJ[A-Za-z0-9_-]{10,}|aHR0c[A-Za-z0-9_-]{8,}|[A-Za-z0-9+/]{28,}={1,2})")
_CONSONANT_RUN_RE = re.compile(r"[bcdfghjklmnpqrstvwxyz]{5,}")
_DIGIT_RUN_RE = re.compile(r"\d+")
_DOUBLE_EXT_RE = re.compile(
    r"\.(com|net|org|pdf|doc|docx)\.(php|html|htm|exe|apk|zip|js)\b"
    r"|/(login|signin|verify|auth)\.(php|asp|aspx|jsp)\b"
)
_EXEC_DROP_RE = re.compile(
    r"\.(exe|scr|bin|msi|apk|bat|cmd|vbs|vbe|dll|iso|hta|elf|sh|pif|dmg|pkg)(\?|$)"
)
_UPLOAD_DIR_RE = re.compile(
    r"/(uploads?|drop|files?|temp|attachments?|wp-content/uploads?|dl|download|bin)/"
)
_HEX16_RE = re.compile(r"[0-9a-f]{16,}", re.IGNORECASE)


def _compute_redirect_features(is_shortener: int, redirect_info: Optional[dict]) -> tuple[dict[str, Optional[int]], str, Optional[str], Optional[str]]:
    """
    Compute the 5 redirect-dependent features and redirect metadata without
    conflating unavailable states (None) with numeric 0.
    """
    if redirect_info is None:
        return (
            {
                "redirect_hop_count": None,
                "cross_domain_redirect_count": None,
                "protocol_downgrade_flag": None,
                "shortener_resolved_flag": 0,
                "shortener_unresolved_flag": 1 if is_shortener else 0,
            },
            "not_attempted",
            None,
            None,
        )

    status = redirect_info.get("redirect_status", "not_attempted")
    final_url = redirect_info.get("final_url")
    error = redirect_info.get("error")

    if status == "resolved":
        return (
            {
                "redirect_hop_count": int(redirect_info.get("hop_count", 0)),
                "cross_domain_redirect_count": int(redirect_info.get("cross_domain_redirects", 0)),
                "protocol_downgrade_flag": 1 if redirect_info.get("protocol_downgrade") else 0,
                "shortener_resolved_flag": 1 if is_shortener else 0,
                "shortener_unresolved_flag": 0,
            },
            "resolved",
            final_url,
            error,
        )

    if status == "not_applicable":
        return (
            {
                "redirect_hop_count": 0,
                "cross_domain_redirect_count": 0,
                "protocol_downgrade_flag": 0,
                "shortener_resolved_flag": 0,
                "shortener_unresolved_flag": 0,
            },
            "not_applicable",
            final_url,
            error,
        )

    # "failed", "blocked_security", or "not_attempted"
    return (
        {
            "redirect_hop_count": None,
            "cross_domain_redirect_count": None,
            "protocol_downgrade_flag": None,
            "shortener_resolved_flag": 0,
            "shortener_unresolved_flag": 1 if is_shortener else 0,
        },
        status,
        final_url,
        error,
    )


def extract_all_features(
    raw_url: str,
    redirect_info: Optional[dict] = None,
    brands: Optional[list[dict]] = None,
) -> dict:
    """
    Extract all 69 structured numeric features plus separated metadata for a single URL.
    When redirect_info has redirect_status == 'resolved' and a final_url, features are
    extracted from the resolved destination URL (matching inference_engine.py).
    Returns {"features": dict[str, int|float|None], "metadata": dict}.
    """
    input_extraction_url = normalize_for_extraction(raw_url)
    input_parsed = parse_url_parts(input_extraction_url)
    input_is_shortener = 1 if is_shortener_host(input_parsed.hostname) else 0

    if (
        redirect_info is not None
        and redirect_info.get("redirect_status") == "resolved"
        and redirect_info.get("final_url")
    ):
        extraction_url = normalize_for_extraction(str(redirect_info["final_url"]))
        parsed = parse_url_parts(extraction_url)
    else:
        extraction_url = input_extraction_url
        parsed = input_parsed

    base_feats, aux = extract_base_features(extraction_url, parsed=parsed, brands=brands)

    hostname = parsed.hostname
    path = parsed.path
    query = parsed.query
    url_lower = extraction_url.lower()
    ulen = max(len(extraction_url), 1)

    letter_cnt = sum(c.isalpha() for c in extraction_url)
    digit_cnt = int(base_feats["num_digits"])
    special_cnt = len(extraction_url) - letter_cnt - digit_cnt

    segments = [seg for seg in path.split("/") if seg]
    segment_entropies = [calculate_shannon_entropy(seg) for seg in segments]
    max_path_token_entropy = max(segment_entropies) if segment_entropies else 0.0
    shortener_slug_entropy = segment_entropies[0] if segments else 0.0

    path_query = f"{path}?{query}" if query else path
    has_encoded_payload = 1 if (_HEX_BLOB_RE.search(path_query) or _B64_BLOB_RE.search(path_query)) else 0

    host_labels = [lbl for lbl in hostname.split(".") if lbl and lbl != "www"]
    core_domain = host_labels[-2] if len(host_labels) >= 2 else (host_labels[0] if host_labels else "")
    alpha_chars = re.sub(r"[^a-z]", "", core_domain)
    vowels = sum(1 for c in alpha_chars if c in "aeiou")
    vowel_ratio = round(vowels / len(alpha_chars), 4) if alpha_chars else 0.4
    consonant_cluster_anomaly = 1 if (
        _CONSONANT_RUN_RE.search(alpha_chars) or (len(alpha_chars) >= 8 and vowel_ratio < 0.15)
    ) else 0

    digit_runs = _DIGIT_RUN_RE.findall(extraction_url)
    max_consecutive_digits = max((len(run) for run in digit_runs), default=0)

    filename = segments[-1] if segments else ""
    stem = filename.rsplit(".", 1)[0] if "." in filename else filename
    has_random_hash_filename = 1 if (
        len(stem) >= 8 and (
            bool(_HEX16_RE.search(stem))
            or (any(c.isdigit() for c in stem) and any(c.isalpha() for c in stem) and calculate_shannon_entropy(stem) >= 3.0)
        )
    ) else 0

    ngram_hits = sum(1 for tok in PHISHING_NGRAM_TOKENS if tok in url_lower)
    char_ngram_phishing_score = round(min(1.0, ngram_hits * 0.25), 4)

    redirect_feats, redirect_status, redirect_final_url, redirect_error = _compute_redirect_features(
        input_is_shortener, redirect_info
    )

    is_abused_dynamic_host = 1 if any(
        hostname == d or hostname.endswith(f".{d}") for d in ABUSED_DYNAMIC_OR_FREE_HOSTS
    ) else 0
    is_abused_paas_host = 1 if any(
        hostname == d or hostname.endswith(f".{d}") for d in ABUSED_PAAS_HOSTING_SUFFIXES
    ) else 0
    is_high_risk_paas = 1 if any(
        hostname == d or hostname.endswith(f".{d}") for d in HIGH_RISK_PAAS_SUFFIXES
    ) else 0

    dom, tld = extract_domain_and_tld(hostname)
    brand_signals = aux["brand_signals"]

    all_features: dict[str, int | float | None] = {
        **base_feats,
        # Indices 28–40: EXTENDED_FEATURE_NAMES[28:]
        "is_https": 1 if url_lower.startswith("https://") else 0,
        "has_www_prefix": 1 if "://www." in url_lower else 0,
        "letter_ratio": letter_cnt / ulen,
        "digit_ratio": digit_cnt / ulen,
        "special_char_ratio": special_cnt / ulen,
        "max_path_token_entropy": max_path_token_entropy,
        "has_encoded_payload": has_encoded_payload,
        "consonant_cluster_anomaly": consonant_cluster_anomaly,
        "max_consecutive_digits": max_consecutive_digits,
        "has_double_extension_or_script": 1 if _DOUBLE_EXT_RE.search(url_lower) else 0,
        "is_executable_drop": 1 if _EXEC_DROP_RE.search(path.lower()) else 0,
        "char_ngram_phishing_score": char_ngram_phishing_score,
        "vowel_ratio": vowel_ratio,
        # Indices 41–53: Advanced features (excluding duplicate is_malware_drop_composite)
        **redirect_feats,
        "shortener_slug_entropy": shortener_slug_entropy,
        "has_port_obfuscation": 1 if (parsed.port is not None and parsed.port not in (80, 443)) else 0,
        "is_upload_drop_dir": 1 if _UPLOAD_DIR_RE.search(path.lower()) else 0,
        "has_random_hash_filename": has_random_hash_filename,
        "is_http_non_ssl": 1 if parsed.scheme == "http" else 0,
        "has_userinfo_at_obfuscation": 1 if (parsed.username is not None or "@" in parsed.netloc) else 0,
        "is_abused_dynamic_host": is_abused_dynamic_host,
        "is_abused_paas_host": is_abused_paas_host,
        # Indices 54–61: Additional implemented codebase features
        "has_non_ascii": aux["has_non_ascii"],
        "brand_max_similarity": brand_signals["brand_max_similarity"],
        "brand_in_subdomain": brand_signals["brand_in_subdomain"],
        "brand_in_path": brand_signals["brand_in_path"],
        "host_num_hyphens": hostname.count("-"),
        "host_suspicious_keywords": sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in hostname),
        "host_digits": sum(c.isdigit() for c in hostname),
        "is_high_risk_paas": is_high_risk_paas,
        # Indices 62–68: Dataset.csv compatibility features
        "dom_len": len(dom),
        "tld_len": len(tld),
        "letter_cnt": letter_cnt,
        "special_cnt": special_cnt,
        "eq_cnt": extraction_url.count("="),
        "qm_cnt": extraction_url.count("?"),
        "amp_cnt": extraction_url.count("&"),
    }

    ordered_features = {name: all_features[name] for name in FEATURE_NAMES_69}
    metadata = {
        "original_url": raw_url,
        "extraction_url": extraction_url,
        "canonical_url": canonicalize_url_for_comparison(extraction_url),
        "hostname": hostname,
        "dom": dom,
        "tld": tld,
        "impersonated_brand": brand_signals["impersonated_brand"],
        "redirect_status": redirect_status,
        "redirect_final_url": redirect_final_url,
        "redirect_error": redirect_error,
    }
    return {"features": ordered_features, "metadata": metadata}


def extract_69_vector(
    raw_url: str,
    redirect_info: Optional[dict] = None,
    brands: Optional[list[dict]] = None,
) -> list[int | float | None]:
    """Return the exact 69-element ordered feature vector."""
    result = extract_all_features(raw_url, redirect_info=redirect_info, brands=brands)
    feats = result["features"]
    return [feats[name] for name in FEATURE_NAMES_69]
