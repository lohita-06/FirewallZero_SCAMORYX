from flask import Blueprint, request, jsonify

from services.qr_analysis import analyse_qr
from services.risk_scoring import calculate_risk

qr_bp = Blueprint("qr", __name__)


@qr_bp.route("/api/scans/qr", methods=["POST"])
def scan_qr():

    qr_image = request.files.get("qr_image")

    if not qr_image:
        return jsonify({
            "error": "Please upload a QR image"
        }), 400

    result = analyse_qr(qr_image.read())

    if not result["valid"]:
        return jsonify(result), 400

    risk = calculate_risk(result["findings"])

    response = {
        "scan_type": "qr",
        "decoded_content": result["decoded_content"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "final_verdict": risk["final_verdict"],
        "findings": result["findings"]
    }

    return jsonify(response)