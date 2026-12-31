from flask import Blueprint, request, jsonify

from services.log_analysis import analyse_logs
from services.risk_scoring import calculate_risk

log_bp = Blueprint("logs", __name__)


@log_bp.route("/api/auth-logs/analyze", methods=["POST"])
def analyze_auth_logs():

    data = request.get_json(silent=True) or {}

    events = data.get("events")

    result = analyse_logs(events)

    if not result["valid"]:
        return jsonify(result), 400

    risk = calculate_risk(result["findings"])

    response = {
        "total_events": result["total_events"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "final_verdict": risk["final_verdict"],
        "findings": result["findings"]
    }

    return jsonify(response)