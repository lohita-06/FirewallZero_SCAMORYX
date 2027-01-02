
from collections import defaultdict
from datetime import datetime, timezone, timedelta


def analyse_logs(events):

    if not isinstance(events, list) or not events:
        return {
            "valid": False,
            "error": "Please provide a list of log events"
        }

    failed_logins = defaultdict(list)
    failed_by_ip = defaultdict(list)
    findings = []

    checks_performed = [
        "event_validation",
        "timestamp_validation",
        "repeated_failed_login_check",
        "login_burst_check",
        "password_spraying_check",
        "successful_login_after_failures_check"
    ]

    # Validate and process events
    for event in events:

        if not isinstance(event, dict):
            return {
                "valid": False,
                "error": "Each event must be an object"
            }

        user_id = event.get("user_id")
        login_status = event.get("login_status")
        timestamp_value = event.get("timestamp")
        ip_address = event.get("ip_address")

        if not user_id or not isinstance(user_id, str):
            return {
                "valid": False,
                "error": "Each event needs a valid user_id"
            }

        if login_status not in ["success", "failed", "unknown"]:
            return {
                "valid": False,
                "error": "Invalid login_status"
            }

        if not isinstance(timestamp_value, str):
            return {
                "valid": False,
                "error": "Each event needs a valid timestamp"
            }

        try:
            timestamp = datetime.fromisoformat(
                timestamp_value.replace("Z", "+00:00")
            )

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)

            timestamp = timestamp.astimezone(timezone.utc)

        except ValueError:
            return {
                "valid": False,
                "error": "Invalid timestamp format"
            }

        if login_status == "failed":

            failed_logins[user_id].append(timestamp)

            if ip_address:
                failed_by_ip[ip_address].append(
                    (user_id, timestamp)
                )

    # Detect repeated failed logins
    for user_id, timestamps in failed_logins.items():

        if len(timestamps) >= 3:

            findings.append({
                "rule_id": "LOG_REPEATED_FAILURES",
                "anomaly_type": "repeated_failed_logins",
                "category": "authentication_anomaly",
                "description": "Repeated failed login attempts detected",
                "severity": "medium",
                "points": 15,
                "evidence": f"{len(timestamps)} failed attempts for one user"
            })

    # Detect login bursts
    for user_id, timestamps in failed_logins.items():

        timestamps.sort()

        for index, timestamp in enumerate(timestamps):

            recent = [
                t for t in timestamps
                if timestamp <= t <= timestamp + timedelta(minutes=10)
            ]

            if len(recent) >= 5:

                findings.append({
                    "rule_id": "LOG_LOGIN_BURST",
                    "anomaly_type": "login_burst",
                    "category": "authentication_anomaly",
                    "description": "A burst of failed login attempts was detected",
                    "severity": "high",
                    "points": 20,
                    "evidence": "At least 5 failures occurred within 10 minutes"
                })

                break

    # Detect possible password spraying
    for ip_address, attempts in failed_by_ip.items():

        recent_users = set()

        for user_id, timestamp in attempts:

            recent_users = {
                uid for uid, event_time in attempts
                if timestamp <= event_time <= timestamp + timedelta(minutes=10)
            }

            if len(recent_users) >= 5:

                findings.append({
                    "rule_id": "LOG_PASSWORD_SPRAYING",
                    "anomaly_type": "possible_password_spraying",
                    "category": "authentication_anomaly",
                    "description": "Failed login attempts across multiple accounts from one IP",
                    "severity": "high",
                    "points": 25,
                    "evidence": "At least 5 different accounts had failures within 10 minutes from one IP"
                })

                break

    # Detect successful login after repeated failures
    events_sorted = sorted(
        events,
        key=lambda e: datetime.fromisoformat(
            e["timestamp"].replace("Z", "+00:00")
        ).replace(tzinfo=timezone.utc)
        if datetime.fromisoformat(
            e["timestamp"].replace("Z", "+00:00")
        ).tzinfo is None
        else datetime.fromisoformat(
            e["timestamp"].replace("Z", "+00:00")
        )
    )

    for event in events_sorted:

        if event["login_status"] != "success":
            continue

        success_time = datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        )

        if success_time.tzinfo is None:
            success_time = success_time.replace(tzinfo=timezone.utc)

        user_id = event["user_id"]

        recent_failures = [
            t for t in failed_logins[user_id]
            if timedelta(0) <= success_time - t <= timedelta(minutes=30)
        ]

        if len(recent_failures) >= 3:

            findings.append({
                "rule_id": "LOG_SUCCESS_AFTER_FAILURES",
                "anomaly_type": "success_after_repeated_failures",
                "category": "authentication_anomaly",
                "description": "Successful login occurred after repeated failures",
                "severity": "high",
                "points": 20,
                "evidence": "A successful login followed at least 3 failures within 30 minutes"
            })

    return {
        "valid": True,
        "total_events": len(events),
        "findings": findings,
        "threat_categories": (
            ["authentication_anomaly"] if findings else []
        ),
        "checks_performed": checks_performed,
        "checks_unavailable": [
            "baseline_deviation_check",
            "impossible_travel_check"
        ],
        "recommended_actions": [
            "Review unusual authentication activity.",
            "Verify suspicious login events."
        ]
    }

