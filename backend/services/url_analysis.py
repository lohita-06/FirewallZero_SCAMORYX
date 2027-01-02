from urllib.parse import urlsplit, urlunsplit
import ipaddress


def analyse_url(url):

    findings = []
    threat_categories = []
    checks_performed = []

    if not url or not isinstance(url, str):
        return {
            "valid": False,
            "error": "URL is required"
        }

    url = url.strip()

    if any(char.isspace() for char in url):
        return {
            "valid": False,
            "error": "URL contains invalid whitespace"
        }

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed_url = urlsplit(url)

        domain = parsed_url.hostname

        if not domain:
            raise ValueError("Missing hostname")

        port = parsed_url.port

    except ValueError:
        return {
            "valid": False,
            "error": "Invalid URL"
        }

    if parsed_url.scheme not in ("http", "https"):
        return {
            "valid": False,
            "error": "Unsupported URL scheme"
        }

    domain = domain.lower()

    normalized_url = urlunsplit((
        parsed_url.scheme.lower(),
        parsed_url.netloc,
        parsed_url.path,
        parsed_url.query,
        parsed_url.fragment
    ))

    # Check HTTPS
    checks_performed.append("https_check")

    if parsed_url.scheme == "http":

        findings.append({
            "rule_id": "URL_NO_HTTPS",
            "category": "suspicious_url_structure",
            "description": "Website does not use HTTPS",
            "severity": "low",
            "points": 3,
            "evidence": "The URL uses HTTP instead of HTTPS"
        })

        threat_categories.append("suspicious_url_structure")

    # Check suspicious user information
    checks_performed.append("userinfo_check")

    if parsed_url.username is not None or parsed_url.password is not None:

        findings.append({
            "rule_id": "URL_USERINFO",
            "category": "suspicious_url_structure",
            "description": "URL contains user information before the hostname",
            "severity": "high",
            "points": 25,
            "evidence": "Username or password information is present in the URL"
        })

        threat_categories.append("suspicious_url_structure")

    # Check IP address hostname
    checks_performed.append("ip_host_check")

    try:
        ipaddress.ip_address(domain)

        findings.append({
            "rule_id": "URL_IP_HOST",
            "category": "suspicious_domain",
            "description": "URL uses an IP address as its hostname",
            "severity": "medium",
            "points": 10,
            "evidence": f"Hostname is an IP address: {domain}"
        })

        threat_categories.append("suspicious_domain")

    except ValueError:
        pass

    # Check punycode
    checks_performed.append("punycode_check")

    if "xn--" in domain:

        findings.append({
            "rule_id": "URL_PUNYCODE",
            "category": "brand_impersonation",
            "description": "Hostname contains a punycode label",
            "severity": "medium",
            "points": 8,
            "evidence": "The hostname contains an encoded international domain label"
        })

        threat_categories.append("brand_impersonation")

    # Check excessive subdomains
    checks_performed.append("subdomain_check")

    domain_parts = domain.split(".")

    if len(domain_parts) > 4:

        findings.append({
            "rule_id": "URL_EXCESSIVE_SUBDOMAINS",
            "category": "suspicious_url_structure",
            "description": "URL contains an unusually large number of subdomains",
            "severity": "medium",
            "points": 5,
            "evidence": f"Hostname contains {len(domain_parts)} labels"
        })

        threat_categories.append("suspicious_url_structure")

    # Check unusual ports
    checks_performed.append("port_check")

    if port is not None and port not in (80, 443):

        findings.append({
            "rule_id": "URL_UNUSUAL_PORT",
            "category": "suspicious_url_structure",
            "description": "URL uses a non-standard port",
            "severity": "low",
            "points": 5,
            "evidence": f"URL uses port {port}"
        })

        threat_categories.append("suspicious_url_structure")

    # Check suspicious words (weak indicators only)
    checks_performed.append("keyword_check")

    suspicious_words = [
        "login",
        "verify",
        "password",
        "bank",
        "account"
    ]

    url_lower = url.lower()

    for word in suspicious_words:

        if word in url_lower:

            findings.append({
                "rule_id": f"URL_KEYWORD_{word.upper()}",
                "category": "suspicious_url_structure",
                "description": f"URL contains the word: {word}",
                "severity": "low",
                "points": 2,
                "evidence": f"The word '{word}' appears in the URL"
            })

            threat_categories.append("suspicious_url_structure")

    return {
        "valid": True,
        "normalized_url": normalized_url,
        "domain_name": domain,
        "url_features": {
            "scheme": parsed_url.scheme,
            "port": port,
            "has_userinfo": parsed_url.username is not None,
            "is_ip_host": False
        },
        "threat_categories": list(set(threat_categories)),
        "findings": findings,
        "checks_performed": checks_performed,
        "checks_unavailable": [
            "threat_intelligence",
            "redirect_check",
            "brand_lookalike_check"
        ]
    }