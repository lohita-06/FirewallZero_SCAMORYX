
from collections import defaultdict


def analyse_logs(events):

    if not isinstance(events, list) or not events:
        return {
            "valid": False,
            "error": "Please provide a list of log events"
        }

    failed_logins = defaultdict(int)

    for event in events:

        if not isinstance(event, dict):
            return {
                "valid": False,
                "error": "Each event must be an object"
            }

        user_id = event.get("user_id")
        login_status = event.get("login_status")

        if not user_id or login_status not in ["success", "failed", "unknown"]:
            return {
                "valid": False,
                "error": "Each event needs a user_id and valid login_status"
            }

        if login_status == "failed":
            failed_logins[user_id] += 1

    findings = []

    for user_id, count in failed_logins.items():

        if count >= 3:
            findings.append({
                "anomaly_type": "repeated_failed_logins",
                "description": f"{count} failed login attempts detected for user {user_id}",
                "points": 30
            })

    return {
        "valid": True,
        "total_events": len(events),
        "findings": findings
    }
