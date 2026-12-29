"""Canonical 69-feature schema and metadata definitions for MobiURL-Guard."""

from dataclasses import dataclass
from typing import Optional

BASE_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_digits",
    "num_special_chars",
    "num_suspicious_keywords",
    "num_subdomains",
    "num_params",
    "num_percent_symbols",
    "has_at_symbol",
    "has_equal_symbol",
    "is_ip_address",
    "is_known_shortener",
    "is_suspicious_tld",
    "has_embedded_domain_in_path",
    "entropy_url",
    "entropy_hostname",
    "entropy_path",
    "entropy_query",
    "is_punycode",
    "is_mixed_script",
    "homoglyph_count",
    "brand_impersonation_flag",
)

EXTENDED_ONLY_FEATURE_NAMES: tuple[str, ...] = (
    "is_https",
    "has_www_prefix",
    "letter_ratio",
    "digit_ratio",
    "special_char_ratio",
    "max_path_token_entropy",
    "has_encoded_payload",
    "consonant_cluster_anomaly",
    "max_consecutive_digits",
    "has_double_extension_or_script",
    "is_executable_drop",
    "char_ngram_phishing_score",
    "vowel_ratio",
)

ADVANCED_FEATURE_NAMES: tuple[str, ...] = (
    "redirect_hop_count",
    "cross_domain_redirect_count",
    "protocol_downgrade_flag",
    "shortener_resolved_flag",
    "shortener_unresolved_flag",
    "shortener_slug_entropy",
    "has_port_obfuscation",
    "is_upload_drop_dir",
    "has_random_hash_filename",
    "is_http_non_ssl",
    "has_userinfo_at_obfuscation",
    "is_abused_dynamic_host",
    "is_abused_paas_host",
)

ADDITIONAL_FEATURE_NAMES: tuple[str, ...] = (
    "has_non_ascii",
    "brand_max_similarity",
    "brand_in_subdomain",
    "brand_in_path",
    "host_num_hyphens",
    "host_suspicious_keywords",
    "host_digits",
    "is_high_risk_paas",
)

DATASET_COMPAT_FEATURE_NAMES: tuple[str, ...] = (
    "dom_len",
    "tld_len",
    "letter_cnt",
    "special_cnt",
    "eq_cnt",
    "qm_cnt",
    "amp_cnt",
)

FEATURE_NAMES_69: tuple[str, ...] = (
    BASE_FEATURE_NAMES
    + EXTENDED_ONLY_FEATURE_NAMES
    + ADVANCED_FEATURE_NAMES
    + ADDITIONAL_FEATURE_NAMES
    + DATASET_COMPAT_FEATURE_NAMES
)

assert len(FEATURE_NAMES_69) == 69, f"Expected 69 features, got {len(FEATURE_NAMES_69)}"
assert len(set(FEATURE_NAMES_69)) == 69, "Duplicate feature names detected in FEATURE_NAMES_69"

REDIRECT_DEPENDENT_FEATURES: frozenset[str] = frozenset({
    "redirect_hop_count",
    "cross_domain_redirect_count",
    "protocol_downgrade_flag",
    "shortener_resolved_flag",
    "shortener_unresolved_flag",
})

METADATA_COLUMNS: tuple[str, ...] = (
    "original_url",
    "extraction_url",
    "canonical_url",
    "label",
    "label_raw",
    "hostname",
    "dom",
    "tld",
    "impersonated_brand",
    "redirect_status",
    "redirect_final_url",
    "redirect_error",
)

VALID_REDIRECT_STATUSES: frozenset[str] = frozenset({
    "not_attempted",
    "resolved",
    "failed",
    "blocked_security",
    "not_applicable",
})


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    dtype: str  # "int" or "float"
    nullable: bool = False
    min_value: float = 0.0
    max_value: Optional[float] = None


_FLOAT_FEATURES: frozenset[str] = frozenset({
    "entropy_url",
    "entropy_hostname",
    "entropy_path",
    "entropy_query",
    "letter_ratio",
    "digit_ratio",
    "special_char_ratio",
    "max_path_token_entropy",
    "char_ngram_phishing_score",
    "vowel_ratio",
    "shortener_slug_entropy",
    "brand_max_similarity",
})

_UNIT_INTERVAL_FEATURES: frozenset[str] = frozenset({
    "letter_ratio",
    "digit_ratio",
    "special_char_ratio",
    "char_ngram_phishing_score",
    "vowel_ratio",
    "brand_max_similarity",
})

_BINARY_FEATURES: frozenset[str] = frozenset({
    "has_at_symbol",
    "has_equal_symbol",
    "is_ip_address",
    "is_known_shortener",
    "is_suspicious_tld",
    "has_embedded_domain_in_path",
    "is_punycode",
    "is_mixed_script",
    "brand_impersonation_flag",
    "is_https",
    "has_www_prefix",
    "has_encoded_payload",
    "consonant_cluster_anomaly",
    "has_double_extension_or_script",
    "is_executable_drop",
    "protocol_downgrade_flag",
    "shortener_resolved_flag",
    "shortener_unresolved_flag",
    "has_port_obfuscation",
    "is_upload_drop_dir",
    "has_random_hash_filename",
    "is_http_non_ssl",
    "has_userinfo_at_obfuscation",
    "is_abused_dynamic_host",
    "is_abused_paas_host",
    "has_non_ascii",
    "brand_in_subdomain",
    "brand_in_path",
    "is_high_risk_paas",
})

_NULLABLE_FEATURES: frozenset[str] = frozenset({
    "redirect_hop_count",
    "cross_domain_redirect_count",
    "protocol_downgrade_flag",
})


def _build_feature_specs() -> dict[str, FeatureSpec]:
    specs: dict[str, FeatureSpec] = {}
    for name in FEATURE_NAMES_69:
        dtype = "float" if name in _FLOAT_FEATURES else "int"
        nullable = name in _NULLABLE_FEATURES
        if name in _BINARY_FEATURES or name in _UNIT_INTERVAL_FEATURES:
            max_val: Optional[float] = 1.0
        else:
            max_val = None
        specs[name] = FeatureSpec(
            name=name,
            dtype=dtype,
            nullable=nullable,
            min_value=0.0,
            max_value=max_val,
        )
    return specs


FEATURE_SPECS: dict[str, FeatureSpec] = _build_feature_specs()
