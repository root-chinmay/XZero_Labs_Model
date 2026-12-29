from feature_extractor.base_features import count_homoglyphs, detect_mixed_scripts
from feature_extractor.constants import CONFUSABLE_MAP


def is_punycode(domain: str) -> bool:
    """Check if domain contains Punycode prefix (xn--)."""
    return "xn--" in (domain or "").lower()


def extract_unicode_features(domain: str) -> dict:
    """Extract all Unicode, Punycode and homoglyph risk indicators."""
    clean = domain or ""
    return {
        "is_punycode": 1 if is_punycode(clean) else 0,
        "is_mixed_script": 1 if detect_mixed_scripts(clean) else 0,
        "homoglyph_count": count_homoglyphs(clean),
        "has_non_ascii": 1 if any(ord(c) > 127 for c in clean) else 0,
    }
