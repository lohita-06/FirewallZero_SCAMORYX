def analyse_email(data):

    findings = []

    sender = data.get("sender_email", "")
    subject = data.get("email_subject", "")
    body = data.get("email_body", "")

    if not sender or not subject or not body:
        return {
            "valid": False,
            "error": "Sender, subject and body are required"
        }

    if "@" not in sender:
        return {
            "valid": False,
            "error": "Invalid sender email"
        }

    suspicious_words = [
        "urgent",
        "verify",
        "password",
        "bank",
        "click here",
        "account suspended"
    ]

    email_text = (subject + " " + body).lower()

    for word in suspicious_words:
        if word in email_text:
            findings.append({
                "description": f"Suspicious word found: {word}",
                "points": 10
            })

    return {
        "valid": True,
        "sender_email": sender,
        "email_subject": subject,
        "findings": findings
    }