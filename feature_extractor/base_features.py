"""28-feature base URL extractor matching FEATURE_NAMES and student_model.json."""

import re
import unicodedata
from difflib import SequenceMatcher
from typing import Optional

from feature_extractor.constants import (
    CONFUSABLE_MAP,
    KNOWN_SHORTENERS,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    calculate_shannon_entropy,
    load_brand_reference,
)
from feature_extractor.normalizer import ParsedURL, is_ip_host, normalize_for_extraction, parse_url_parts
from feature_extractor.schema import BASE_FEATURE_NAMES

_SPECIAL_EXCLUDED: frozenset[str] = frozenset({":", "/", ".", "-", "_", "?", "=", "&"})
_EMBEDDED_DOMAIN_EXTS: tuple[str, ...] = (".com", ".net", ".org", ".xyz", ".top")
_LEET_TABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def detect_mixed_scripts(text: str) -> bool:
    """Detect presence of >1 Unicode script (LATIN, CYRILLIC, GREEK, ARABIC, HEBREW, DEVANAGARI)."""
    if text.isascii():
        return False
    scripts: set[str] = set()
    for char in text:
        if not char.isalpha():
            continue
        try:
            name = unicodedata.name(char)
        except ValueError:
            continue
        for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "DEVANAGARI"):
            if script in name:
                scripts.add(script)
                break
    return len(scripts) > 1


def count_homoglyphs(text: str) -> int:
    """Count known confusable homoglyphic characters in text."""
    if text.isascii():
        return 0
    return sum(1 for ch in text if ch in CONFUSABLE_MAP)


def _normalize_confusables(token: str) -> list[str]:
    low = token.lower()
    v1 = low.translate(_LEET_TABLE).replace("rn", "m").replace("vv", "w")
    v2 = low.replace("1", "i").translate(_LEET_TABLE).replace("rn", "m").replace("vv", "w")
    return [low] if (v1 == low and v2 == low) else list(dict.fromkeys([low, v1, v2]))


def extract_brand_signals(
    hostname: str,
    full_url: str,
    brands: Optional[list[dict]] = None,
) -> dict:
    """Detect brand impersonation in core domain, subdomains, or URL path."""
    if brands is None:
        brands = load_brand_reference()

    domain_lower = hostname.lower()
    full_url_lower = full_url.lower()
    if not domain_lower:
        return {
            "brand_max_similarity": 0.0,
            "brand_impersonation_flag": 0,
            "brand_in_subdomain": 0,
            "brand_in_path": 0,
            "impersonated_brand": None,
        }

    max_similarity = 0.0
    detected_brand: Optional[str] = None
    is_impersonating = 0
    brand_in_subdomain = 0
    brand_in_path = 0

    domain_clean = re.sub(r"^www\.", "", domain_lower)
    domain_labels = [lbl for lbl in domain_clean.split(".") if lbl]
    core_domain = domain_labels[-2] if len(domain_labels) >= 2 else (domain_labels[0] if domain_labels else "")
    core_tokens = ([core_domain] + core_domain.split("-") + core_domain.split("_")) if core_domain else []
    tok_variants = [
        tv
        for tok in core_tokens
        if len(tok) >= 4
        for tv in _normalize_confusables(tok)
    ]
    core_variants = _normalize_confusables(core_domain) if core_domain else []
    subdomains = ".".join(domain_labels[:-2]) if len(domain_labels) > 2 else ""
    sub_variants = _normalize_confusables(subdomains) if subdomains else []
    path_part = full_url_lower.split(domain_lower, 1)[-1] if domain_lower in full_url_lower else ""

    sm_by_tv = {tv: SequenceMatcher(None, "", tv) for tv in tok_variants}

    for brand in brands:
        brand_name = brand["name"]
        official_domains = [d.lower() for d in brand.get("domains", [])]
        if any(domain_lower == d or domain_lower.endswith(f".{d}") for d in official_domains):
            continue

        for alias in (a.lower() for a in brand.get("aliases", [])):
            if any(alias in cv for cv in core_variants):
                max_similarity = 1.0
                detected_brand = brand_name
                is_impersonating = 1
                break

            alen = len(alias)
            for tv, sm in sm_by_tv.items():
                tlen = len(tv)
                upper_bound = (2.0 * min(alen, tlen)) / (alen + tlen)
                if upper_bound <= max_similarity and (upper_bound < 0.85 or alen < 4):
                    continue
                sm.set_seq1(alias)
                sim = sm.ratio()
                if sim > max_similarity:
                    max_similarity = sim
                if sim >= 0.85 and alen >= 4:
                    detected_brand = brand_name
                    is_impersonating = 1

            if sub_variants and any(alias in sv for sv in sub_variants):
                brand_in_subdomain = 1
                detected_brand = brand_name
                is_impersonating = 1

            if alias in path_part:
                brand_in_path = 1
                if not detected_brand:
                    detected_brand = brand_name

    return {
        "brand_max_similarity": round(max_similarity, 4),
        "brand_impersonation_flag": is_impersonating,
        "brand_in_subdomain": brand_in_subdomain,
        "brand_in_path": brand_in_path,
        "impersonated_brand": detected_brand,
    }


def extract_base_features(
    url: str,
    parsed: Optional[ParsedURL] = None,
    brands: Optional[list[dict]] = None,
) -> tuple[dict[str, int | float], dict]:
    """
    Extract the exact 28 base features from a normalized extraction URL.
    Returns (base_feature_dict, aux_signals_dict) where aux_signals_dict carries
    brand/unicode intermediate values reused by extended_features.
    """
    extraction_url = normalize_for_extraction(url) if parsed is None else parsed.extraction_url
    if parsed is None:
        parsed = parse_url_parts(extraction_url)

    hostname = parsed.hostname
    path = parsed.path
    query = parsed.query
    url_lower = extraction_url.lower()

    labels = hostname.split(".") if hostname else []
    num_subdomains = max(0, len(labels) - 2) if len(labels) >= 2 else 0
    tld = labels[-1] if labels else ""

    brand_signals = extract_brand_signals(hostname, extraction_url, brands=brands)
    has_non_ascii = 1 if any(ord(c) > 127 for c in hostname) else 0

    features: dict[str, int | float] = {
        "url_length": len(extraction_url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": extraction_url.count("."),
        "num_hyphens": extraction_url.count("-"),
        "num_underscores": extraction_url.count("_"),
        "num_slashes": extraction_url.count("/"),
        "num_digits": sum(c.isdigit() for c in extraction_url),
        "num_special_chars": sum(
            1 for c in extraction_url if not c.isalnum() and c not in _SPECIAL_EXCLUDED
        ),
        "num_suspicious_keywords": sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower),
        "num_subdomains": num_subdomains,
        "num_params": len(query.split("&")) if query else 0,
        "num_percent_symbols": extraction_url.count("%"),
        "has_at_symbol": 1 if "@" in extraction_url else 0,
        "has_equal_symbol": 1 if "=" in extraction_url else 0,
        "is_ip_address": 1 if is_ip_host(hostname) else 0,
        "is_known_shortener": 1 if hostname in KNOWN_SHORTENERS else 0,
        "is_suspicious_tld": 1 if tld in SUSPICIOUS_TLDS else 0,
        "has_embedded_domain_in_path": 1 if any(ext in path.lower() for ext in _EMBEDDED_DOMAIN_EXTS) else 0,
        "entropy_url": calculate_shannon_entropy(extraction_url),
        "entropy_hostname": calculate_shannon_entropy(hostname),
        "entropy_path": calculate_shannon_entropy(path),
        "entropy_query": calculate_shannon_entropy(query),
        "is_punycode": 1 if "xn--" in hostname else 0,
        "is_mixed_script": 1 if detect_mixed_scripts(hostname) else 0,
        "homoglyph_count": count_homoglyphs(hostname),
        "brand_impersonation_flag": brand_signals["brand_impersonation_flag"],
    }

    aux = {
        "has_non_ascii": has_non_ascii,
        "brand_signals": brand_signals,
    }
    return features, aux


def extract_base_vector(url: str, brands: Optional[list[dict]] = None) -> list[int | float]:
    """Return the ordered 28-element base feature vector."""
    feats, _ = extract_base_features(url, brands=brands)
    return [feats[name] for name in BASE_FEATURE_NAMES]
