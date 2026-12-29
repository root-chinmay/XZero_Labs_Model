"""Tests for 69-feature extraction correctness and Dataset.csv parity."""

from feature_extractor import extract_69_vector, extract_all_features, validate_feature_row


def test_dataset_csv_sample_parity():
    res = extract_all_features("https://www.rmit.edu.au/")
    f = res["features"]
    m = res["metadata"]

    assert validate_feature_row(f, m).valid
    assert len(extract_69_vector("https://www.rmit.edu.au/")) == 69

    assert f["url_length"] == 24
    assert f["dom_len"] == 11
    assert f["tld_len"] == 6
    assert m["dom"] == "rmit.edu.au"
    assert m["tld"] == "edu.au"
    assert f["is_ip_address"] == 0
    assert f["num_subdomains"] == 2  # len(["www","rmit","edu","au"]) - 2 (matches domain_features.py)
    assert f["letter_cnt"] == 17
    assert f["num_digits"] == 0
    assert f["special_cnt"] == 7
    assert f["num_special_chars"] == 0
    assert f["num_dots"] == 3
    assert f["num_slashes"] == 3
    assert f["is_https"] == 1
    assert f["is_http_non_ssl"] == 0
    assert f["path_length"] == 1
    assert f["query_length"] == 0
    assert abs(f["entropy_url"] - 3.7091) < 1e-4


def test_schemeless_url_extraction():
    res = extract_all_features("www.cerny-online.com/rosegardens/")
    f = res["features"]
    assert f["has_www_prefix"] == 1
    assert f["is_http_non_ssl"] == 1
    assert f["is_https"] == 0
    assert f["url_length"] == len("http://www.cerny-online.com/rosegardens/")
    assert f["path_length"] == len("/rosegardens/")


def test_obfuscation_homoglyph_brand_and_paas_signals():
    # Brand impersonation + PaaS + digits + hyphens + executable drop
    url = "https://paypa1-secure-99.web.app/uploads/drop1234abcd5678.exe?token=eyJhbGciOiJIUzI1NiJ9"
    res = extract_all_features(url)
    f = res["features"]
    assert validate_feature_row(f, res["metadata"]).valid
    assert f["brand_impersonation_flag"] == 1
    assert f["is_high_risk_paas"] == 1
    assert f["is_abused_paas_host"] == 1
    assert f["is_executable_drop"] == 1
    assert f["is_upload_drop_dir"] == 1
    assert f["has_encoded_payload"] == 1
    assert f["host_digits"] == 3  # 1, 9, 9
    assert f["host_num_hyphens"] == 2
    assert f["host_suspicious_keywords"] >= 1

    # Cyrillic homoglyph + punycode + IPv6
    homo = extract_all_features("https://xn--pple-43d.com/аuth")
    assert homo["features"]["is_punycode"] == 1

    cyr = extract_all_features("https://раypal.com/")
    assert cyr["features"]["is_mixed_script"] == 1
    assert cyr["features"]["homoglyph_count"] >= 2
    assert cyr["features"]["has_non_ascii"] == 1

    ip6 = extract_all_features("http://[2001:db8::1]:8080/login")
    assert ip6["features"]["is_ip_address"] == 1
    assert ip6["features"]["has_port_obfuscation"] == 1
