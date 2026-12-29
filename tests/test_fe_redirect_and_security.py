"""Tests for SSRF protection, embedded redirect extraction, and 5-state redirect semantics."""

from feature_extractor import extract_all_features, resolve_redirect_chain, validate_feature_row
from feature_extractor.redirect_resolver import extract_embedded_redirect_target, is_public_ip_address


def test_ssrf_ip_blocking():
    assert is_public_ip_address("127.0.0.1") is False
    assert is_public_ip_address("10.0.0.1") is False
    assert is_public_ip_address("172.16.0.1") is False
    assert is_public_ip_address("192.168.1.10") is False
    assert is_public_ip_address("169.254.169.254") is False
    assert is_public_ip_address("100.64.0.1") is False
    assert is_public_ip_address("::1") is False
    assert is_public_ip_address("fc00::1") is False
    assert is_public_ip_address("8.8.8.8") is True
    # RFC 6052 NAT64 (64:ff9b::/96): allow only when embedded IPv4 is public
    assert is_public_ip_address("64:ff9b::3128:16be") is True   # 49.40.22.190 (public)
    assert is_public_ip_address("64:ff9b::a29f:8c9f") is True   # 162.159.140.159 (public)
    assert is_public_ip_address("64:ff9b::7f00:1") is False     # 127.0.0.1 (loopback)
    assert is_public_ip_address("64:ff9b::0a00:1") is False     # 10.0.0.1 (private)
    assert is_public_ip_address("64:ff9b::c0a8:101") is False   # 192.168.1.1 (private)


def test_resolve_redirect_blocks_private_and_bad_schemes():
    bad_scheme = resolve_redirect_chain("file:///etc/passwd")
    assert bad_scheme["redirect_status"] == "blocked_security"
    assert bad_scheme["hop_count"] is None

    private_target = resolve_redirect_chain("http://127.0.0.1/admin", resolve_all=True)
    assert private_target["redirect_status"] == "blocked_security"
    assert private_target["hop_count"] is None


def test_embedded_redirect_extraction():
    raw = "https://example.com/go?redirect=https%3A%2F%2Fevil.xyz%2Flogin"
    assert extract_embedded_redirect_target(raw) == "https://evil.xyz/login"

    b64 = "https://example.com/go?url=aHR0cHM6Ly9ldmlsLnh5ei9sb2dpbg=="
    assert extract_embedded_redirect_target(b64) == "https://evil.xyz/login"


def test_redirect_five_states_preserve_null_vs_zero():
    # 1. not_attempted (offline)
    r1 = extract_all_features("https://bit.ly/3xyz", redirect_info=None)
    assert r1["metadata"]["redirect_status"] == "not_attempted"
    assert r1["features"]["redirect_hop_count"] is None
    assert r1["features"]["shortener_unresolved_flag"] == 1
    assert validate_feature_row(r1["features"], r1["metadata"]).valid

    # 2. not_applicable
    r2 = resolve_redirect_chain("https://www.python.org/downloads/")
    assert r2["redirect_status"] == "not_applicable"
    f2 = extract_all_features("https://www.python.org/downloads/", redirect_info=r2)
    assert f2["features"]["redirect_hop_count"] == 0
    assert f2["features"]["shortener_unresolved_flag"] == 0

    # 3. resolved (simulated) — features must be extracted from final_url
    r3 = extract_all_features(
        "https://bit.ly/3xyz",
        redirect_info={
            "redirect_status": "resolved",
            "hop_count": 2,
            "cross_domain_redirects": 1,
            "protocol_downgrade": True,
            "final_url": "http://evil.xyz/login",
            "error": None,
        },
    )
    assert r3["metadata"]["original_url"] == "https://bit.ly/3xyz"
    assert r3["metadata"]["extraction_url"] == "http://evil.xyz/login"
    assert r3["features"]["hostname_length"] == len("evil.xyz")
    assert r3["features"]["is_suspicious_tld"] == 1
    assert r3["features"]["redirect_hop_count"] == 2
    assert r3["features"]["cross_domain_redirect_count"] == 1
    assert r3["features"]["protocol_downgrade_flag"] == 1
    assert r3["features"]["shortener_resolved_flag"] == 1
    assert r3["features"]["shortener_unresolved_flag"] == 0

    # 4. failed
    r4 = extract_all_features(
        "https://bit.ly/3xyz",
        redirect_info={"redirect_status": "failed", "final_url": "https://bit.ly/3xyz", "error": "timeout"},
    )
    assert r4["features"]["redirect_hop_count"] is None
    assert r4["features"]["shortener_unresolved_flag"] == 1

    # 5. blocked_security
    r5 = extract_all_features(
        "https://bit.ly/3xyz",
        redirect_info={"redirect_status": "blocked_security", "final_url": "https://bit.ly/3xyz", "error": "SSRF"},
    )
    assert r5["features"]["protocol_downgrade_flag"] is None
    assert r5["features"]["shortener_unresolved_flag"] == 1
