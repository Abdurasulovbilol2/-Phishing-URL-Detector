import pytest

from detector import URLValidationError, analyse_url, validate_url


def test_legitimate_https_url_is_low_or_medium_risk():
    result = analyse_url("https://www.example.com/products")
    assert result["classification"] in ("Low Risk", "Medium Risk")
    assert result["details"]["uses_https"] is True


def test_http_url_is_not_low_risk():
    result = analyse_url("http://example.com")
    assert result["score"] >= 20


def test_ip_address_url_is_high_risk_indicator():
    result = analyse_url("http://192.168.1.1/login/verify-account")
    assert result["details"]["uses_ip_address"] is True
    assert any("IP address" in item for item in result["indicators"])


def test_suspicious_url_receives_high_risk_score():
    url = "http://secure-login.verify-account.example-security.com/confirm-password@transfer"
    result = analyse_url(url)
    assert result["classification"] == "High Risk"
    assert result["score"] >= 65


def test_empty_input_is_invalid():
    with pytest.raises(URLValidationError):
        validate_url("   ")


def test_invalid_hostname_is_invalid():
    with pytest.raises(URLValidationError):
        validate_url("https://bad_host_name")


def test_embedded_credentials_are_invalid():
    with pytest.raises(URLValidationError):
        validate_url("https://user:password@example.com")


def test_very_long_url_is_invalid():
    with pytest.raises(URLValidationError):
        validate_url("https://example.com/" + ("a" * 2100))


def test_scheme_is_added_when_missing():
    assert validate_url("example.com") == "https://example.com"


def test_scores_are_always_bounded():
    result = analyse_url("http://192.168.0.1/login/verify/account/" + "a" * 300)
    assert 0 <= result["score"] <= 100
