"""Unified URL feature extraction facade backed by the 69-feature `feature_extractor` package."""

from typing import Optional

from feature_extractor import (
    BASE_FEATURE_NAMES,
    FEATURE_NAMES_69 as _FEATURE_NAMES_69,
    extract_all_features,
    extract_base_vector,
)
from feature_extractor.constants import (
    PHISHING_NGRAM_TOKENS as _PHISHING_NGRAM_TOKENS,
    SUSPICIOUS_KEYWORDS as _SUSPICIOUS_KEYWORDS,
)
from feature_extractor.schema import (
    EXTENDED_ONLY_FEATURE_NAMES,
    REDIRECT_DEPENDENT_FEATURES,
)

SUSPICIOUS_KEYWORDS = list(_SUSPICIOUS_KEYWORDS)
PHISHING_NGRAM_TOKENS = list(_PHISHING_NGRAM_TOKENS)

FEATURE_NAMES = list(BASE_FEATURE_NAMES)
EXTENDED_FEATURE_NAMES = list(BASE_FEATURE_NAMES + EXTENDED_ONLY_FEATURE_NAMES)
FEATURE_NAMES_69 = list(_FEATURE_NAMES_69)

# Explicit numeric sentinel for nullable redirect telemetry when feeding ML models.
MISSING_REDIRECT_SENTINEL = -1.0


def normalize_redirect_info(redirect_info: Optional[dict]) -> Optional[dict]:
    """Normalize legacy or canonical redirect_info dicts for `feature_extractor`."""
    if redirect_info is None:
        return None
    if "redirect_status" in redirect_info:
        return redirect_info

    resolved_ok = bool(redirect_info.get("resolved_successfully") or redirect_info.get("resolved"))
    err = redirect_info.get("resolution_error") or redirect_info.get("error")
    if resolved_ok:
        status = "resolved"
    elif err and str(err).lower().startswith("blocked"):
        status = "blocked_security"
    elif err:
        status = "failed"
    else:
        status = "not_attempted"

    return {
        "redirect_status": status,
        "final_url": redirect_info.get("final_url"),
        "hop_count": redirect_info.get("hop_count", 0),
        "cross_domain_redirects": redirect_info.get("cross_domain_redirects", 0),
        "protocol_downgrade": bool(redirect_info.get("protocol_downgrade")),
        "error": err,
    }


def adapt_69_features_for_model(features: dict) -> list[float]:
    """
    Explicit model-adapter layer converting a 69-feature dict into a finite float vector.
    Nullable redirect features (`None`) map to `MISSING_REDIRECT_SENTINEL` (-1.0) so
    downstream ML models remain clean without mutating the canonical extractor output.
    """
    vec: list[float] = []
    for name in FEATURE_NAMES_69:
        val = features.get(name)
        if val is None:
            vec.append(MISSING_REDIRECT_SENTINEL if name in REDIRECT_DEPENDENT_FEATURES else 0.0)
        else:
            vec.append(float(val))
    return vec


def extract_url_feature_dict(
    url: str,
    brand_reference: list = None,
    redirect_info: dict = None,
) -> dict:
    """Extract all 69 features + `_meta` diagnostics via `feature_extractor`."""
    res = extract_all_features(
        url or "",
        redirect_info=normalize_redirect_info(redirect_info),
        brands=brand_reference,
    )
    feats = dict(res["features"])
    meta = res["metadata"]
    feats["_meta"] = {
        "hostname": meta["hostname"],
        "dom": meta["dom"],
        "tld": meta["tld"],
        "extraction_url": meta["extraction_url"],
        "canonical_url": meta["canonical_url"],
        "redirect_status": meta["redirect_status"],
        "is_abused_dynamic_host": feats["is_abused_dynamic_host"],
        "is_abused_paas_host": feats["is_abused_paas_host"],
        "is_high_risk_paas": feats["is_high_risk_paas"],
        "host_num_hyphens": feats["host_num_hyphens"],
        "host_suspicious_keywords": feats["host_suspicious_keywords"],
        "host_digits": feats["host_digits"],
        "impersonated_brand": meta["impersonated_brand"],
        "brand_max_similarity": feats["brand_max_similarity"],
    }
    return feats


def extract_url_vector(url: str, brand_reference: list = None) -> list[float]:
    """Extract ordered 28-element base feature vector matching `FEATURE_NAMES`."""
    return [float(v) for v in extract_base_vector(url or "", brands=brand_reference)]


def extract_extended_url_vector(url: str, brand_reference: list = None) -> list[float]:
    """Extract 41-dimensional extended lexical + structural + obfuscation feature vector."""
    res = extract_all_features(url or "", brands=brand_reference)
    feats = res["features"]
    return [float(feats[name]) for name in EXTENDED_FEATURE_NAMES]


def extract_69_model_vector(
    url: str,
    redirect_info: dict = None,
    brand_reference: list = None,
) -> list[float]:
    """Extract the complete 69-dimensional numeric feature vector adapted for ML models."""
    res = extract_all_features(
        url or "",
        redirect_info=normalize_redirect_info(redirect_info),
        brands=brand_reference,
    )
    return adapt_69_features_for_model(res["features"])


def extract_advanced_url_features(url: str, redirect_info: dict = None) -> dict:
    """Extract advanced obfuscation, DGA, payload, hosting, and redirect telemetry features."""
    res = extract_all_features(url or "", redirect_info=normalize_redirect_info(redirect_info))
    f = res["features"]
    return {
        "redirect_hop_count": int(f["redirect_hop_count"] or 0),
        "cross_domain_redirect_count": int(f["cross_domain_redirect_count"] or 0),
        "protocol_downgrade_flag": int(f["protocol_downgrade_flag"] or 0),
        "shortener_resolved_flag": int(f["shortener_resolved_flag"]),
        "shortener_unresolved_flag": int(f["shortener_unresolved_flag"]),
        "shortener_slug_entropy": float(f["shortener_slug_entropy"]),
        "max_path_token_entropy": float(f["max_path_token_entropy"]),
        "has_encoded_payload": int(f["has_encoded_payload"]),
        "consonant_cluster_anomaly": int(f["consonant_cluster_anomaly"]),
        "max_consecutive_digits": int(f["max_consecutive_digits"]),
        "has_port_obfuscation": int(f["has_port_obfuscation"]),
        "has_double_extension_or_script": int(f["has_double_extension_or_script"]),
        "is_executable_drop": int(f["is_executable_drop"]),
        "is_upload_drop_dir": int(f["is_upload_drop_dir"]),
        "has_random_hash_filename": int(f["has_random_hash_filename"]),
        "is_malware_drop_composite": int(f["is_executable_drop"]),
        "is_http_non_ssl": int(f["is_http_non_ssl"]),
        "has_userinfo_at_obfuscation": int(f["has_userinfo_at_obfuscation"]),
        "char_ngram_phishing_score": float(f["char_ngram_phishing_score"]),
        "vowel_ratio": float(f["vowel_ratio"]),
        "is_abused_dynamic_host": int(f["is_abused_dynamic_host"]),
        "is_abused_paas_host": int(f["is_abused_paas_host"]),
    }
