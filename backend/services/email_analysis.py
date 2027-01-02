import re
from urllib.parse import urlparse
from services.url_analysis import analyse_url


def analyse_email(data):

    findings = []
    threat_categories = []
    checks_performed = []

    sender = data.get("sender_email", "").strip()
    subject = data.get("email_subject", "").strip()
    body = data.get("email_body", "").strip()

    reply_to = data.get("reply_to_email", "").strip()
    display_name = data.get("sender_display_name", "")

    # Validate required fields
    if not sender or not subject or not body:
        return {
            "valid": False,
            "error": "Sender, subject and body are required"
        }

    # Validate sender email
    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    if not re.match(email_pattern, sender):
        return {
            "valid": False,
            "error": "Invalid sender email"
        }

    checks_performed.append("sender_validation")

    # Check sender and reply-to mismatch
    if reply_to and re.match(email_pattern, reply_to):

        sender_domain = sender.split("@")[-1].lower()
        reply_domain = reply_to.split("@")[-1].lower()

        checks_performed.append("reply_to_check")

        if sender_domain != reply_domain:

            findings.append({
                "rule_id": "EMAIL_REPLY_TO_MISMATCH",
                "category": "sender_spoofing_indicator",
                "description": "Sender and reply-to domains do not match",
                "severity": "medium",
                "points": 10,
                "evidence": "Different sender and reply-to domains"
            })

            threat_categories.append("sender_spoofing_indicator")

    # Check suspicious words
    suspicious_words = [
        "urgent",
        "verify",
        "password",
        "bank",
        "click here",
        "account suspended"
    ]

    email_text = (subject + " " + body).lower()

    checks_performed.append("content_keyword_check")

    for word in suspicious_words:

        if word in email_text:

            findings.append({
                "rule_id": f"EMAIL_KEYWORD_{word.upper().replace(' ', '_')}",
                "category": "social_engineering",
                "description": f"Suspicious word found: {word}",
                "severity": "low",
                "points": 3,
                "evidence": f"The phrase '{word}' appears in the email"
            })

            threat_categories.append("social_engineering")

    # Extract URLs from email body
    url_pattern = r'https?://[^\s<>"\']+'

    extracted_urls = re.findall(url_pattern, body)

    url_results = []

    checks_performed.append("embedded_url_extraction")

    for extracted_url in extracted_urls:

        result = analyse_url(extracted_url)

        if result.get("valid"):

            url_results.append({
                "url": extracted_url,
                "analysis": result
            })

    # Authentication headers are optional
    headers = data.get("email_headers", {})

    if headers:
        checks_performed.append("email_header_availability")
    else:
        checks_unavailable = [
            "spf_check",
            "dkim_check",
            "dmarc_check"
        ]

    return {
        "valid": True,
        "sender_email": sender,
        "sender_display_name": display_name,
        "reply_to_email": reply_to,
        "email_subject": subject,
        "threat_categories": list(set(threat_categories)),
        "findings": findings,
        "extracted_urls": extracted_urls,
        "url_results": url_results,
        "checks_performed": checks_performed,
        "checks_unavailable": [
            "spf_check",
            "dkim_check",
            "dmarc_check",
            "attachment_scanning"
        ]
    }