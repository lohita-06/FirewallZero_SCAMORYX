from datetime import datetime, timezone
from uuid import uuid4


def correlate_incidents(data):

    if not isinstance(data, dict):
        return {
            "valid": False,
            "error": "Invalid correlation data"
        }

    event_ids = data.get("related_event_ids", [])
    scan_ids = data.get("related_scan_ids", [])
    anomaly_ids = data.get("related_anomaly_ids", [])

    # Validate input
    if not all(isinstance(x, list) for x in [
        event_ids, scan_ids, anomaly_ids
    ]):
        return {
            "valid": False,
            "error": "Event, scan and anomaly IDs must be lists"
        }

    if not any([event_ids, scan_ids, anomaly_ids]):
        return {
            "valid": False,
            "error": "At least one event, scan or anomaly ID is required"
        }

    # Remove duplicate IDs
    event_ids = list(dict.fromkeys(event_ids))
    scan_ids = list(dict.fromkeys(scan_ids))
    anomaly_ids = list(dict.fromkeys(anomaly_ids))

    # Read supporting evidence
    shared_indicators = data.get("shared_indicators", [])
    time_relationship = data.get("time_relationship", False)

    if not isinstance(shared_indicators, list):
        return {
            "valid": False,
            "error": "Shared indicators must be a list"
        }

    # Calculate correlation confidence
    confidence = 0
    reasons = []

    if shared_indicators:
        confidence += 50
        reasons.append("Shared indicators were identified")

    if time_relationship is True:
        confidence += 25
        reasons.append("Events have a meaningful time relationship")

    if event_ids and scan_ids:
        confidence += 15
        reasons.append("Authentication events and scans are linked")

    if scan_ids and anomaly_ids:
        confidence += 10
        reasons.append("Scans and anomalies are linked")

    confidence = min(confidence, 100)

    # Do not create a correlation without supporting evidence
    if confidence == 0:
        return {
            "valid": False,
            "error": "Insufficient evidence to correlate these records"
        }

    # Determine correlation type
    if shared_indicators:
        correlation_type = "shared_indicator"
    elif event_ids and scan_ids:
        correlation_type = "cross_channel"
    elif time_relationship:
        correlation_type = "time_related"
    else:
        correlation_type = "related_activity"

    response = {
        "valid": True,

        "correlation_id": str(uuid4()),

        "incident_id": data.get("incident_id") or str(uuid4()),

        "related_event_ids": event_ids,
        "related_scan_ids": scan_ids,
        "related_anomaly_ids": anomaly_ids,

        "correlation_type": correlation_type,

        "correlation_confidence": confidence,

        "correlation_reason": "; ".join(reasons),

        "correlated_at": datetime.now(timezone.utc).isoformat()
    }

    return response