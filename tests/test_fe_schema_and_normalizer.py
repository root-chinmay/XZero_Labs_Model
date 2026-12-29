"""Tests for 69-feature schema integrity, normalization, and domain/TLD parsing."""

from feature_extractor.normalizer import (
    canonicalize_url_for_comparison,
    extract_domain_and_tld,
    normalize_for_extraction,
)
from feature_extractor.schema import (
    ADDITIONAL_FEATURE_NAMES,
    ADVANCED_FEATURE_NAMES,
    BASE_FEATURE_NAMES,
    DATASET_COMPAT_FEATURE_NAMES,
    EXTENDED_ONLY_FEATURE_NAMES,
    FEATURE_NAMES_69,
    FEATURE_SPECS,
)


def test_schema_exact_count_and_uniqueness():
    assert len(BASE_FEATURE_NAMES) == 28
    assert len(EXTENDED_ONLY_FEATURE_NAMES) == 13
    assert len(ADVANCED_FEATURE_NAMES) == 13
    assert len(ADDITIONAL_FEATURE_NAMES) == 8
    assert len(DATASET_COMPAT_FEATURE_NAMES) == 7
    assert len(FEATURE_NAMES_69) == 69
    assert len(set(FEATURE_NAMES_69)) == 69
    assert "is_malware_drop_composite" not in FEATURE_NAMES_69
    assert "host_digits" in FEATURE_NAMES_69
    assert "is_high_risk_paas" in FEATURE_NAMES_69
    assert set(FEATURE_SPECS.keys()) == set(FEATURE_NAMES_69)


def test_normalization_preserves_trailing_slash_and_adds_http():
    assert normalize_for_extraction("  https://www.rmit.edu.au/  ") == "https://www.rmit.edu.au/"
    assert (
        normalize_for_extraction("feedback.theeyefoundation.com/Login/index/63750241/7373759420")
        == "http://feedback.theeyefoundation.com/Login/index/63750241/7373759420"
    )
    assert normalize_for_extraction("www.cerny-online.com/rosegardens/") == "http://www.cerny-online.com/rosegardens/"


def test_canonicalize_url_for_comparison():
    assert canonicalize_url_for_comparison("https://www.rmit.edu.au:443/?utm_source=x#top") == "https://www.rmit.edu.au"


def test_extract_domain_and_tld():
    assert extract_domain_and_tld("www.rmit.edu.au") == ("rmit.edu.au", "edu.au")
    assert extract_domain_and_tld("login.paypal.com") == ("paypal.com", "com")
    assert extract_domain_and_tld("192.168.1.1") == ("192.168.1.1", "")
