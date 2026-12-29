
from urllib.parse import urlparse
import ipaddress

def analyze_url(url):

    url = url.strip()

    if not url:
        return {
            "score": 0,
            "risk": "Unknown",
            "domain": "Not available",
            "reasons": ["Please enter a URL."]
        }

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname or "Unknown"

    score = 0
    reasons = []

    # Check HTTPS
    if parsed.scheme != "https":
        score += 20
        reasons.append("Website does not use HTTPS.")

    # Check IP address
    try:
        ipaddress.ip_address(domain)
        score += 25
        reasons.append("URL uses an IP address instead of a domain.")
    except ValueError:
        pass

    # Suspicious keywords
    suspicious_words = [
        "login", "verify", "update",
        "secure", "account", "banking"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 10
            reasons.append(
                f"Suspicious keyword detected: {word}"
            )

    # Check @ symbol
    if "@" in url:
        score += 20
        reasons.append("URL contains an @ symbol.")

    # Check URL length
    if len(url) > 100:
        score += 10
        reasons.append("Unusually long URL.")

    score = min(score, 100)

    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    if not reasons:
        reasons.append("No suspicious patterns detected.")

    return {
        "score": score,
        "risk": risk,
        "domain": domain,
        "reasons": reasons
    }
