def calculate_risk(findings, checks_performed=None,
                   checks_unavailable=None,
                   required_checks=None,
                   confidence_score=None,
                   confirmed_malicious=False):

    checks_performed = checks_performed or []
    checks_unavailable = checks_unavailable or []
    required_checks = required_checks or []

    # Avoid counting the same rule repeatedly
    unique_findings = {}

    for finding in findings:

        rule_id = finding.get("rule_id")

        if rule_id:
            if rule_id not in unique_findings:
                unique_findings[rule_id] = finding

            else:
                if finding.get("points", 0) > unique_findings[rule_id].get("points", 0):
                    unique_findings[rule_id] = finding

        else:
            unique_findings[id(finding)] = finding

    # Calculate risk score
    risk_score = sum(
        finding.get("points", 0)
        for finding in unique_findings.values()
    )

    risk_score = max(0, min(risk_score, 100))

    # Determine risk level
    if risk_score < 20:
        risk_level = "low"

    elif risk_score < 40:
        risk_level = "medium"

    elif risk_score < 70:
        risk_level = "high"

    else:
        risk_level = "critical"

    # Determine verdict
    if risk_score < 20:

        if required_checks and all(
            check in checks_performed
            for check in required_checks
        ) and not checks_unavailable:
            verdict = "safe"

        else:
            verdict = "unknown"

    elif risk_score < 40:
        verdict = "suspicious"

    elif risk_score < 70:
        verdict = "potential_phishing"

    else:
        if confirmed_malicious:
            verdict = "malicious"
        else:
            verdict = "potential_phishing"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence_score": confidence_score,
        "final_verdict": verdict,
        "checks_performed": checks_performed,
        "checks_unavailable": checks_unavailable,
        "scoring_version": "1.0"
    }