
from src.risk_scoring import calculate_risk_score


def test_critical_risk_score():

    incidents = [{
        "incident_id": "INC-001",
        "username": "admin",
        "severity": "CRITICAL",
        "incident_type": "POTENTIAL_ACCOUNT_COMPROMISE"
    }]

    alerts = [
        {"alert_type": "BRUTE_FORCE", "username": "admin"},
        {"alert_type": "SUCCESS_AFTER_BRUTE_FORCE", "username": "admin"},
        {"alert_type": "SUSPICIOUS_POWERSHELL", "username": "admin"},
        {"alert_type": "SUSPICIOUS_POWERSHELL", "username": "admin"},
        {"alert_type": "PRIVILEGE_ESCALATION", "username": "admin"}
    ]

    results = calculate_risk_score(incidents, alerts)

    assert results[0]["risk_score"] == 95
    assert results[0]["risk_level"] == "CRITICAL"


def test_low_risk_score():

    incidents = [{
        "incident_id": "INC-002",
        "username": "user1",
        "severity": "LOW",
        "incident_type": "TEST_INCIDENT"
    }]

    alerts = [
        {"alert_type": "BRUTE_FORCE", "username": "user1"}
    ]

    results = calculate_risk_score(incidents, alerts)

    assert results[0]["risk_score"] == 20
    assert results[0]["risk_level"] == "LOW"


def test_duplicate_alerts_are_not_counted_twice():

    incidents = [{
        "incident_id": "INC-003",
        "username": "admin",
        "first_seen": "2026-12-24T09:00:00",
        "last_seen": "2026-12-24T09:10:00"
    }]

    alerts = [
        {
            "alert_type": "SUSPICIOUS_POWERSHELL",
            "username": "admin",
            "timestamp": "2026-12-24T09:02:00"
        },
        {
            "alert_type": "SUSPICIOUS_POWERSHELL",
            "username": "admin",
            "timestamp": "2026-12-24T09:03:00"
        },
        {
            "alert_type": "SUSPICIOUS_POWERSHELL",
            "username": "admin",
            "timestamp": "2026-12-24T09:04:00"
        }
    ]

    results = calculate_risk_score(incidents, alerts)

    assert results[0]["risk_score"] == 15


def test_alerts_outside_incident_period_are_ignored():

    incidents = [{
        "incident_id": "INC-004",
        "username": "admin",
        "first_seen": "2026-12-24T09:00:00",
        "last_seen": "2026-12-24T09:10:00"
    }]

    alerts = [
        {
            "alert_type": "BRUTE_FORCE",
            "username": "admin",
            "timestamp": "2026-12-24T09:02:00"
        },
        {
            "alert_type": "PRIVILEGE_ESCALATION",
            "username": "admin",
            "timestamp": "2026-12-24T12:00:00"
        }
    ]

    results = calculate_risk_score(incidents, alerts)

    assert results[0]["risk_score"] == 20

