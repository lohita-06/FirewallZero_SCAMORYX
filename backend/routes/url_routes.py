from flask import Blueprint, request, jsonify

from services.url_analysis import analyse_url
from services.risk_scoring import calculate_risk

url_bp = Blueprint("url", __name__)


@url_bp.route("/api/scans/url", methods=["POST"])
def scan_url():

    data = request.get_json(silent=True) or {}

    scanned_url = data.get("scanned_url")

    if not scanned_url:
        return jsonify({"error": "Please provide a URL"}), 400

    result = analyse_url(scanned_url)

    if not result["valid"]:
        return jsonify(result), 400

    risk = calculate_risk(result["findings"])

    response = {
        "scan_type": "url",
        "scanned_url": scanned_url,
        "normalized_url": result["normalized_url"],
        "domain_name": result["domain_name"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "final_verdict": risk["final_verdict"],
        "findings": result["findings"],
        "recommended_actions": [
            "Verify the website address before entering personal information."
        ]
    }

    return jsonify(response)