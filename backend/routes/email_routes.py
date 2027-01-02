from flask import Blueprint, request, jsonify
from datetime import datetime, timezone
from uuid import uuid4

from services.email_analysis import analyse_email
from services.risk_scoring import calculate_risk

email_bp = Blueprint("email", __name__)


@email_bp.route("/api/scans/email", methods=["POST"])
def scan_email():

    data = request.get_json(silent=True) or {}

    # Analyze email
    result = analyse_email(data)

    if not result.get("valid"):
        return jsonify(result), 400

    findings = result.get("findings", [])
    checks_performed = result.get("checks_performed", [])
    checks_unavailable = result.get("checks_unavailable", [])
    threat_categories = result.get("threat_categories", [])

    # Calculate confidence score
    total_checks = len(checks_performed) + len(checks_unavailable)

    confidence_score = (
        round((len(checks_performed) / total_checks) * 100)
        if total_checks else 0
    )

    # Calculate risk
    risk = calculate_risk(
        findings,
        checks_performed=checks_performed,
        checks_unavailable=checks_unavailable,
        required_checks=checks_performed,
        confidence_score=confidence_score
    )

    response = {

        "scan_id": str(uuid4()),
        "scan_type": "email",
        "status": "completed",

        "sender_email": result["sender_email"],
        "sender_display_name": result.get("sender_display_name"),
        "reply_to_email": result.get("reply_to_email"),
        "email_subject": result["email_subject"],

        "threat_categories": threat_categories,

        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "confidence_score": confidence_score,
        "final_verdict": risk["final_verdict"],

        "findings": findings,

        "checks_performed": checks_performed,
        "checks_unavailable": checks_unavailable,

        "recommended_actions": [
            "Verify the sender's email address.",
            "Avoid clicking suspicious links.",
            "Do not share passwords or sensitive information in response to suspicious emails."
        ],

        "scoring_version": risk["scoring_version"],
        "scanned_at": datetime.now(timezone.utc).isoformat(),

        "details": result

    }

    return jsonify(response), 200