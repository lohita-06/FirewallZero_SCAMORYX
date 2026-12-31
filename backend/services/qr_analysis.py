import cv2
import numpy as np

from services.url_analysis import analyse_url


def analyse_qr(image_bytes):

    image_array = np.frombuffer(image_bytes, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

    if image is None:
        return {
            "valid": False,
            "error": "Invalid image"
        }

    detector = cv2.QRCodeDetector()
    decoded_data, points, _ = detector.detectAndDecode(image)

    if not decoded_data:
        return {
            "valid": False,
            "error": "No QR code found"
        }

    findings = []
    url_result = None

    if decoded_data.startswith(("http://", "https://")):

        url_result = analyse_url(decoded_data)

        if url_result["valid"]:
            findings = url_result["findings"]

    return {
        "valid": True,
        "decoded_content": decoded_data,
        "url_result": url_result,
        "findings": findings
    }