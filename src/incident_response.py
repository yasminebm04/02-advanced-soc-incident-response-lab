
# ==========================================
# ADVANCED SOC - INCIDENT RESPONSE
# ==========================================

RESPONSE_PLAYBOOKS = {

    "POTENTIAL_ACCOUNT_COMPROMISE": [
        "Review authentication logs",
        "Temporarily disable the compromised account",
        "Reset the user's credentials",
        "Investigate suspicious PowerShell activity",
        "Review recently created accounts",
        "Check for privilege escalation",
        "Preserve security logs as evidence"
    ],

    "DEFAULT": [
        "Collect additional security information",
        "Review related security events",
        "Document investigation findings"
    ]
}


def generate_response_plan(incidents):

    response_plans = []

    print("\n[+] Starting incident response planning...")

    for incident in incidents:

        incident_type = incident["incident_type"]

        playbook = RESPONSE_PLAYBOOKS.get(
            incident_type,
            RESPONSE_PLAYBOOKS["DEFAULT"]
        )

        response_plan = {
            "incident_id": incident["incident_id"],
            "username": incident["username"],
            "severity": incident.get("risk_level", incident["severity"]),
            "recommended_actions": playbook.copy(),
            "status": "PENDING"
        }

        response_plans.append(response_plan)

    print(
        f"[+] Response planning completed: "
        f"{len(response_plans)} plans generated"
    )

    return response_plans
