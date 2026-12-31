from urllib.parse import urlparse

def analyse_url(url):

    findings = []

    if not url:
        return {
            "valid": False,
            "error": "URL is required"
        }

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed_url = urlparse(url)

    if not parsed_url.hostname:
        return {
            "valid": False,
            "error": "Invalid URL"
        }

    domain = parsed_url.hostname

    if parsed_url.scheme == "http":
        findings.append({
            "description": "Website does not use HTTPS",
            "points": 20
        })

    if "@" in parsed_url.netloc:
        findings.append({
            "description": "URL contains an unusual @ symbol",
            "points": 30
        })

    suspicious_words = [
        "login",
        "verify",
        "password",
        "bank",
        "account"
    ]

    for word in suspicious_words:
        if word in url.lower():
            findings.append({
                "description": f"URL contains the word: {word}",
                "points": 10
            })

    return {
        "valid": True,
        "normalized_url": url,
        "domain_name": domain,
        "findings": findings
    }