from flask import Blueprint, request, jsonify
from datetime import datetime, timezone
from uuid import uuid4

from services.url_analysis import analyse_url
from services.risk_scoring import calculate_risk

url_bp = Blueprint("url", __name__)


@url_bp.route("/api/scans/url", methods=["POST"])
def scan_url():

    data = request.get_json(silent=True) or {}

    scanned_url = data.get("scanned_url")

    if not isinstance(scanned_url, str) or not scanned_url.strip():
        return jsonify({
            "valid": False,
            "error": "Please provide a valid URL"
        }), 400

    # Analyze URL
    result = analyse_url(scanned_url.strip())

    if not result.get("valid"):
        return jsonify(result), 400

    findings = result.get("findings", [])
    checks_performed = result.get("checks_performed", [])
    checks_unavailable = result.get("checks_unavailable", [])
    threat_categories = result.get("threat_categories", [])

    # Calculate confidence based on available checks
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

    # Prepare common API response
    response = {
        "scan_id": str(uuid4()),
        "scan_type": "url",
        "status": "completed",

        "scanned_url": scanned_url,
        "normalized_url": result["normalized_url"],
        "domain_name": result["domain_name"],

        "threat_categories": threat_categories,

        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "confidence_score": confidence_score,
        "final_verdict": risk["final_verdict"],

        "findings": findings,

        "checks_performed": checks_performed,
        "checks_unavailable": checks_unavailable,

        "recommended_actions": [
            "Verify the website address before entering personal information.",
            "Avoid sharing sensitive information on suspicious websites."
        ],

        "scoring_version": risk["scoring_version"],
        "scanned_at": datetime.now(timezone.utc).isoformat(),

        "details": result
    }

    return jsonify(response), 200