from feature_extractor.constants import calculate_shannon_entropy
from feature_extractor.normalizer import normalize_for_extraction, parse_url_parts


def extract_entropy_features(url: str) -> dict:
    """Extract Shannon entropy across URL segments using the canonical feature_extractor."""
    extraction_url = normalize_for_extraction(url or "")
    parsed = parse_url_parts(extraction_url)
    return {
        "entropy_url": calculate_shannon_entropy(extraction_url),
        "entropy_hostname": calculate_shannon_entropy(parsed.hostname),
        "entropy_path": calculate_shannon_entropy(parsed.path),
        "entropy_query": calculate_shannon_entropy(parsed.query),
    }
