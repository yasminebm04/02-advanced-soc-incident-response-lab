
from src.mitre_mapping import map_alerts_to_mitre


def test_map_brute_force_to_mitre():
    alerts = [
        {
            "alert_type": "BRUTE_FORCE",
            "username": "admin"
        }
    ]

    mapped = map_alerts_to_mitre(alerts)

    assert mapped[0]["mitre"]["technique_id"] == "T1110"
    assert mapped[0]["mitre"]["technique_name"] == "Brute Force"
    assert mapped[0]["mitre"]["tactic"] == "Credential Access"


def test_map_suspicious_powershell_to_mitre():
    alerts = [
        {
            "alert_type": "SUSPICIOUS_POWERSHELL",
            "username": "admin"
        }
    ]

    mapped = map_alerts_to_mitre(alerts)

    assert mapped[0]["mitre"]["technique_id"] == "T1059.001"
    assert mapped[0]["mitre"]["technique_name"] == "PowerShell"
    assert mapped[0]["mitre"]["tactic"] == "Execution"


def test_unmapped_privilege_escalation():
    alerts = [
        {
            "alert_type": "PRIVILEGE_ESCALATION",
            "username": "admin"
        }
    ]

    mapped = map_alerts_to_mitre(alerts)

    assert mapped[0]["mitre"]["technique_id"] is None
    assert mapped[0]["mitre"]["technique_name"] == (
        "Unmapped - Requires Investigation"
    )
