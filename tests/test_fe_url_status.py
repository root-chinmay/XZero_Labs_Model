"""Unit tests for URL expansion and active/expired pre-model gating."""

from unittest.mock import MagicMock, patch

from feature_extractor import expand_and_check_url, gate_url_before_model


def _mock_response(status_code: int, headers: dict | None = None, body: bytes = b""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.raw = MagicMock()
    resp.raw.read.return_value = body
    return resp


@patch("feature_extractor.url_status.is_public_host", return_value=(True, None))
@patch("requests.Session.request")
def test_shortener_expands_to_active_destination(mock_req, _mock_dns):
    # Hop 1: HEAD 301 -> https://example.com/landing
    # Hop 2: HEAD 200 -> falls through to GET 200 OK
    mock_req.side_effect = [
        _mock_response(301, {"Location": "https://example.com/landing"}),
        _mock_response(200),
        _mock_response(200, body=b"<html>Welcome</html>"),
    ]
    res = gate_url_before_model("https://bit.ly/3xyz")
    assert res["expanded_url"] == "https://example.com/landing"
    assert res["url_status"] == "active"
    assert res["is_expired"] is False
    assert res["should_pass_to_model"] is True
    assert res["output_label"] == "ready_for_model"
    assert res["hop_count"] == 1


@patch("feature_extractor.url_status.is_public_host", return_value=(True, None))
@patch("requests.Session.request")
def test_404_and_410_marked_expired_and_skipped(mock_req, _mock_dns):
    mock_req.side_effect = [_mock_response(404), _mock_response(404)]
    res_404 = gate_url_before_model("https://bit.ly/dead404")
    assert res_404["url_status"] == "expired"
    assert res_404["is_expired"] is True
    assert res_404["should_pass_to_model"] is False
    assert res_404["output_label"] == "expired"

    mock_req.side_effect = [_mock_response(410)]
    res_410 = gate_url_before_model("https://tinyurl.com/gone410")
    assert res_410["url_status"] == "expired"
    assert res_410["output_label"] == "expired"


@patch("feature_extractor.url_status.is_public_host", return_value=(True, None))
@patch("requests.Session.request")
def test_soft_404_body_marked_expired(mock_req, _mock_dns):
    mock_req.side_effect = [
        _mock_response(200),
        _mock_response(200, body=b"<html><body>Sorry, this link has expired.</body></html>"),
    ]
    res = expand_and_check_url("https://short.io/old")
    assert res.url_status == "expired"
    assert res.is_expired is True
    assert res.should_pass_to_model is False


def test_ssrf_blocked_before_request():
    res = gate_url_before_model("http://127.0.0.1/secret")
    assert res["url_status"] == "blocked_security"
    assert res["should_pass_to_model"] is False
