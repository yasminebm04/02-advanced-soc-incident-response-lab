
# ==========================================
# ADVANCED SOC - RISK SCORING
# ==========================================

from datetime import datetime

from config.settings import RISK_LEVELS


ALERT_WEIGHTS = {
    "BRUTE_FORCE": 20,
    "SUCCESS_AFTER_BRUTE_FORCE": 30,
    "SUSPICIOUS_POWERSHELL": 15,
    "PRIVILEGE_ESCALATION": 30,
    "ACCOUNT_CREATION": 10
}


def calculate_risk_score(incidents, alerts):

    scored_incidents = []

    print("\n[+] Starting risk assessment...")

    for incident in incidents:

        username = incident["username"]

        # Retrieve the incident time boundaries
        first_seen = incident.get("first_seen")
        last_seen = incident.get("last_seen")

        unique_alert_types = set()

        # Find alerts related to this incident
        for alert in alerts:

            if alert["username"] != username:
                continue

            # Filter alerts by incident time range when available
            if first_seen and last_seen:

                alert_time = datetime.fromisoformat(
                    alert["timestamp"]
                )

                start_time = datetime.fromisoformat(first_seen)
                end_time = datetime.fromisoformat(last_seen)

                if not start_time <= alert_time <= end_time:
                    continue

            unique_alert_types.add(alert["alert_type"])

        # Calculate score using unique alert categories
        score = sum(
            ALERT_WEIGHTS.get(alert_type, 0)
            for alert_type in unique_alert_types
        )

        # Prevent scores above 100
        score = min(score, 100)

        # Determine risk level
        risk_level = "LOW"

        for level, (minimum, maximum) in RISK_LEVELS.items():

            if minimum <= score <= maximum:
                risk_level = level
                break

        scored_incident = incident.copy()

        scored_incident["risk_score"] = score
        scored_incident["risk_level"] = risk_level
        scored_incident["evaluated_alert_types"] = sorted(
            unique_alert_types
        )

        scored_incidents.append(scored_incident)

        print(
            f"[+] {username}: "
            f"Risk score = {score}/100 "
            f"({risk_level})"
        )

    print(
        f"[+] Risk assessment completed: "
        f"{len(scored_incidents)} incidents evaluated"
    )

    return scored_incidents
