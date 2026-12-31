def calculate_risk(findings):

    risk_score = 0

    for finding in findings:
        risk_score += finding["points"]

    risk_score = min(risk_score, 100)

    if risk_score < 30:
        risk_level = "low"

    elif risk_score < 50:
        risk_level = "medium"

    elif risk_score < 80:
        risk_level = "high"

    else:
        risk_level = "critical"

    if risk_score >= 80:
        verdict = "potential_phishing"
    elif risk_score >= 30:
        verdict = "suspicious"
    else:
        verdict = "unknown"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "final_verdict": verdict
    }