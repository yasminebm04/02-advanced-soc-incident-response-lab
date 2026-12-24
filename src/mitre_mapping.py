
# ==========================================
# ADVANCED SOC - MITRE ATT&CK MAPPING
# ==========================================

MITRE_MAPPING = {

    "BRUTE_FORCE": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access"
    },

    "SUCCESS_AFTER_BRUTE_FORCE": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access"
    },

    "SUSPICIOUS_POWERSHELL": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution"
    },

    "ACCOUNT_CREATION": {
        "technique_id": "T1136.001",
        "technique_name": "Create Account: Local Account",
        "tactic": "Persistence"
    },

    "PRIVILEGE_ESCALATION": {
        "technique_id": None,
        "technique_name": "Unmapped - Requires Investigation",
        "tactic": "Privilege Escalation"
    }
}


def map_alerts_to_mitre(alerts):

    mapped_alerts = []

    print("\n[+] Starting MITRE ATT&CK mapping...")

    for alert in alerts:

        alert_type = alert["alert_type"]

        mitre_data = MITRE_MAPPING.get(alert_type)

        mapped_alert = alert.copy()

        if mitre_data:

            mapped_alert["mitre"] = mitre_data.copy()

        else:

            mapped_alert["mitre"] = {
                "technique_id": None,
                "technique_name": "Unknown",
                "tactic": "Unknown"
            }

        mapped_alerts.append(mapped_alert)

    print(
        f"[+] MITRE mapping completed: "
        f"{len(mapped_alerts)} alerts processed"
    )

    return mapped_alerts
