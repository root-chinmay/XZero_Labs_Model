from difflib import SequenceMatcher
from feature_extractor.base_features import extract_brand_signals
from feature_extractor.constants import load_brand_reference


def calculate_similarity(s1: str, s2: str) -> float:
    """Calculate character-level normalized sequence similarity (0.0 to 1.0)."""
    return SequenceMatcher(None, s1.lower(), s2.lower()).ratio()


def extract_brand_impersonation_features(domain: str, full_url: str, brands: list = None) -> dict:
    """Delegate brand impersonation detection to the canonical feature_extractor."""
    return extract_brand_signals(domain, full_url, brands=brands)
