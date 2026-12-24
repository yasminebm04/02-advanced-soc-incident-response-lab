
from src.correlation_engine import correlate_alerts


def test_correlate_valid_attack_sequence():

    alerts = [
        {
            "alert_type": "BRUTE_FORCE",
            "username": "admin",
            "timestamp": "2026-12-24T09:00:00"
        },
        {
            "alert_type": "SUCCESS_AFTER_BRUTE_FORCE",
            "username": "admin",
            "timestamp": "2026-12-24T09:02:00"
        },
        {
            "alert_type": "SUSPICIOUS_POWERSHELL",
            "username": "admin",
            "timestamp": "2026-12-24T09:03:00"
        }
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 1
    assert incidents[0]["incident_type"] == "POTENTIAL_ACCOUNT_COMPROMISE"
    assert incidents[0]["severity"] == "CRITICAL"


def test_no_correlation_outside_time_window():

    alerts = [
        {
            "alert_type": "BRUTE_FORCE",
            "username": "admin",
            "timestamp": "2026-12-24T09:00:00"
        },
        {
            "alert_type": "SUCCESS_AFTER_BRUTE_FORCE",
            "username": "admin",
            "timestamp": "2026-12-24T09:11:00"
        },
        {
            "alert_type": "SUSPICIOUS_POWERSHELL",
            "username": "admin",
            "timestamp": "2026-12-24T09:12:00"
        }
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 0


def test_no_correlation_when_powershell_precedes_login():

    alerts = [
        {
            "alert_type": "BRUTE_FORCE",
            "username": "admin",
            "timestamp": "2026-12-24T09:00:00"
        },
        {
            "alert_type": "SUSPICIOUS_POWERSHELL",
            "username": "admin",
            "timestamp": "2026-12-24T09:01:00"
        },
        {
            "alert_type": "SUCCESS_AFTER_BRUTE_FORCE",
            "username": "admin",
            "timestamp": "2026-12-24T09:02:00"
        }
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 0
