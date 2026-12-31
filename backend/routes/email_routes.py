from flask import Blueprint, request, jsonify

from services.email_analysis import analyse_email
from services.risk_scoring import calculate_risk

email_bp = Blueprint("email", __name__)


@email_bp.route("/api/scans/email", methods=["POST"])
def scan_email():

    data = request.get_json(silent=True) or {}

    result = analyse_email(data)

    if not result["valid"]:
        return jsonify(result), 400

    risk = calculate_risk(result["findings"])

    response = {
        "scan_type": "email",
        "sender_email": result["sender_email"],
        "email_subject": result["email_subject"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "final_verdict": risk["final_verdict"],
        "findings": result["findings"]
    }

    return jsonify(response)