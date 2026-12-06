"""Rule-based phishing URL analysis.

This module performs static analysis only. It does not make network requests,
open URLs, or execute any submitted content.
"""

from urllib.parse import urlparse
import ipaddress
import re


SUSPICIOUS_WORDS = (
    "login", "verify", "secure", "account", "update", "bank", "signin",
    "confirm", "password", "wallet", "suspend", "credential", "invoice",
)
SUSPICIOUS_CHARACTERS = ("@", "//", "%", "\\", "<", ">")
MAX_URL_LENGTH = 2048


class URLValidationError(ValueError):
    """Raised when a URL cannot be safely analysed."""


def validate_url(raw_url):
    """Return a sanitised URL or raise URLValidationError."""
    if not isinstance(raw_url, str):
        raise URLValidationError("A URL is required.")

    url = raw_url.strip()
    if not url:
        raise URLValidationError("Please enter a URL.")
    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError("The URL is too long to analyse safely.")
    if any(character in url for character in ("\r", "\n", "\x00")):
        raise URLValidationError("The URL contains invalid characters.")

    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", url):
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise URLValidationError("Only HTTP and HTTPS URLs are allowed.")
    if not parsed.hostname:
        raise URLValidationError("The URL does not contain a valid hostname.")
    if parsed.username or parsed.password:
        raise URLValidationError("URLs containing embedded credentials are not allowed.")

    hostname = parsed.hostname
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        if len(hostname) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*", hostname):
            raise URLValidationError("The URL contains an invalid hostname.")

    return url


def _contains_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def analyse_url(raw_url):
    """Analyse a URL and return a score, classification, and indicators."""
    url = validate_url(raw_url)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path.lower()
    full_url = url.lower()

    indicators = []
    score = 0

    if len(url) >= 75:
        score += 12
        indicators.append("The URL is unusually long")

    dot_count = hostname.count(".")
    if dot_count >= 4:
        score += 15
        indicators.append("The hostname contains many dots")

    subdomain_count = max(dot_count - 1, 0)
    if subdomain_count >= 3:
        score += 12
        indicators.append("The hostname has an unusually high number of subdomains")

    if _contains_ip_address(hostname):
        score += 25
        indicators.append("The hostname is an IP address instead of a domain name")

    if parsed.scheme != "https":
        score += 20
        indicators.append("The URL does not use HTTPS")

    found_characters = [character for character in SUSPICIOUS_CHARACTERS if character in url]
    if found_characters:
        score += 10
        indicators.append("Suspicious characters were found: " + ", ".join(found_characters))

    suspicious_words = sorted({word for word in SUSPICIOUS_WORDS if word in full_url})
    if suspicious_words:
        score += min(18, 6 * len(suspicious_words))
        indicators.append("Suspicious words were found: " + ", ".join(suspicious_words))
    if len(suspicious_words) >= 3:
        score += 10
        indicators.append("Several authentication or account terms appear in the URL")

    if "--" in hostname or re.search(r"-[a-z0-9]+-[a-z0-9]+", hostname):
        score += 10
        indicators.append("The hostname contains unusual hyphen patterns")

    if len(path) > 100:
        score += 8
        indicators.append("The URL path is unusually long")

    if len(parsed.query) > 100:
        score += 8
        indicators.append("The URL contains an unusually long query string")

    score = min(score, 100)
    if score < 35:
        classification = "Low Risk"
        recommendation = "Low-risk result: remain cautious and verify the domain before entering sensitive information."
    elif score < 65:
        classification = "Medium Risk"
        recommendation = "Medium-risk result: verify the source through an official channel before visiting or sharing credentials."
    else:
        classification = "High Risk"
        recommendation = "High-risk result: avoid opening the URL or entering personal or financial information."

    return {
        "url": url,
        "score": score,
        "classification": classification,
        "indicators": indicators or ["No significant suspicious indicators detected"],
        "recommendation": recommendation,
        "details": {
            "url_length": len(url),
            "dot_count": dot_count,
            "subdomain_count": subdomain_count,
            "uses_https": parsed.scheme == "https",
            "hostname": hostname,
            "uses_ip_address": _contains_ip_address(hostname),
            "path_length": len(parsed.path),
        },
    }
