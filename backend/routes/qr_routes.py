from flask import Blueprint, request, jsonify
from datetime import datetime, timezone
from uuid import uuid4

from services.qr_analysis import analyse_qr
from services.risk_scoring import calculate_risk

qr_bp = Blueprint("qr", __name__)


@qr_bp.route("/api/scans/qr", methods=["POST"])
def scan_qr():

    qr_image = request.files.get("qr_image")

    if not qr_image:
        return jsonify({
            "valid": False,
            "error": "Please upload a QR image"
        }), 400

    # Analyze QR image
    result = analyse_qr(qr_image.read())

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
        "scan_type": "qr",
        "status": "completed",

        "decoded_content": result["decoded_content"],
        "content_type": result.get("content_type"),

        "threat_categories": threat_categories,

        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "confidence_score": confidence_score,
        "final_verdict": risk["final_verdict"],

        "findings": findings,

        "checks_performed": checks_performed,
        "checks_unavailable": checks_unavailable,

        "recommended_actions": result.get(
            "recommended_actions", []
        ),

        "scoring_version": risk["scoring_version"],
        "scanned_at": datetime.now(timezone.utc).isoformat(),

        "details": result

    }

    return jsonify(response), 200