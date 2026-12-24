
# ==========================================
# ADVANCED SOC - CORRELATION ENGINE
# ==========================================

from collections import defaultdict
from datetime import datetime, timedelta

from config.settings import CORRELATION_WINDOW_MINUTES


def correlate_alerts(alerts):

    incidents = []

    print("\n[+] Starting alert correlation...")

    # Group alerts by username
    alerts_by_user = defaultdict(list)

    for alert in alerts:

        username = alert["username"]
        alerts_by_user[username].append(alert)

    # Analyze each user's alerts
    for username, user_alerts in alerts_by_user.items():

        # Sort alerts chronologically
        sorted_alerts = sorted(
            user_alerts,
            key=lambda alert: datetime.fromisoformat(
                alert["timestamp"]
            )
        )

        # Look for brute-force incidents
        for brute_force_alert in sorted_alerts:

            if brute_force_alert["alert_type"] != "BRUTE_FORCE":
                continue

            start_time = datetime.fromisoformat(
                brute_force_alert["timestamp"]
            )

            end_time = start_time + timedelta(
                minutes=CORRELATION_WINDOW_MINUTES
            )

            # Collect alerts within the correlation window
            related_alerts = []

            for alert in sorted_alerts:

                alert_time = datetime.fromisoformat(
                    alert["timestamp"]
                )

                if start_time <= alert_time <= end_time:
                    related_alerts.append(alert)

            # Identify the required alert types
            success_alerts = [
                alert for alert in related_alerts
                if alert["alert_type"] == "SUCCESS_AFTER_BRUTE_FORCE"
                and datetime.fromisoformat(alert["timestamp"]) > start_time
            ]

            powershell_alerts = [
                alert for alert in related_alerts
                if alert["alert_type"] == "SUSPICIOUS_POWERSHELL"
            ]

            # Verify that PowerShell activity happened
            # after the successful login
            suspicious_activity_after_login = False

            for success_alert in success_alerts:

                success_time = datetime.fromisoformat(
                    success_alert["timestamp"]
                )

                if any(
                    datetime.fromisoformat(alert["timestamp"])
                    > success_time
                    for alert in powershell_alerts
                ):
                    suspicious_activity_after_login = True
                    break

            # Correlate the complete attack sequence
            if (
                success_alerts
                and suspicious_activity_after_login
            ):

                incidents.append({
                    "incident_id": f"INC-{len(incidents) + 1:03d}",
                    "username": username,
                    "severity": "CRITICAL",
                    "incident_type": "POTENTIAL_ACCOUNT_COMPROMISE",
                    "description": (
                        f"Brute force followed by a successful login "
                        f"and suspicious PowerShell activity "
                        f"detected for user {username}"
                    ),
                    "related_alerts": len(related_alerts),
                    "correlation_window_minutes": (
                        CORRELATION_WINDOW_MINUTES
                    ),
                    "first_seen": brute_force_alert["timestamp"],
                    "last_seen": related_alerts[-1]["timestamp"],
                    "correlation_evidence": [
                        "BRUTE_FORCE",
                        "SUCCESS_AFTER_BRUTE_FORCE",
                        "SUSPICIOUS_POWERSHELL"
                    ]
                })

    print(
        f"[+] Correlation completed: "
        f"{len(incidents)} incidents identified"
    )

    return incidents
