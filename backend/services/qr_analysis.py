import cv2
import numpy as np

from services.url_analysis import analyse_url


def analyse_qr(image_bytes):

    findings = []
    threat_categories = []
    checks_performed = []

    # Check image input
    if not image_bytes or not isinstance(image_bytes, bytes):
        return {
            "valid": False,
            "error": "Invalid or missing image"
        }

    # Limit image size to 5 MB
    if len(image_bytes) > 5 * 1024 * 1024:
        return {
            "valid": False,
            "error": "Image size exceeds 5 MB"
        }

    checks_performed.append("image_validation")

    # Convert image bytes into an image
    image_array = np.frombuffer(image_bytes, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

    if image is None:
        return {
            "valid": False,
            "error": "Invalid image"
        }

    # Decode QR code
    checks_performed.append("qr_decoding")

    detector = cv2.QRCodeDetector()
    decoded_data, points, _ = detector.detectAndDecode(image)

    if not decoded_data:
        return {
            "valid": False,
            "error": "No QR code found"
        }

    decoded_data = decoded_data.strip()

    # Classify QR content
    checks_performed.append("content_classification")

    content_type = "unknown"
    url_result = None
    payment_details = None

    lower_data = decoded_data.lower()

    if lower_data.startswith(("http://", "https://")):

        content_type = "url"

        # Analyze URL using the shared URL analyzer
        url_result = analyse_url(decoded_data)

        if url_result.get("valid"):
            findings = url_result.get("findings", [])
            threat_categories = url_result.get(
                "threat_categories", []
            )

    elif lower_data.startswith("upi://"):

        content_type = "payment"

        payment_details = {
            "payment_type": "UPI",
            "validation_status": "not_verified"
        }

    elif lower_data.startswith("begin:vcard") or lower_data.startswith("mecard:"):

        content_type = "contact"

    elif lower_data.startswith("wifi:"):

        content_type = "wifi"

    elif decoded_data.strip():

        content_type = "plain_text"

    return {
        "valid": True,
        "decoded_content": decoded_data,
        "content_type": content_type,
        "url_result": url_result,
        "payment_details": payment_details,
        "threat_categories": threat_categories,
        "findings": findings,
        "checks_performed": checks_performed,
        "checks_unavailable": [
            "payment_destination_verification",
            "contact_safety_check",
            "wifi_security_check"
        ],
        "recommended_actions": [
            "Do not automatically open the QR destination.",
            "Verify payment details before making a payment."
        ]
    }