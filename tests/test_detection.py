
from src.detection_engine import detect_threats


def test_detect_brute_force():

    events = []

    for minute in range(5):

        events.append({
            "timestamp": f"2026-12-24T09:0{minute}:00",
            "event_type": "login_failed",
            "username": "admin",
            "hostname": "WORKSTATION-01"
        })

    alerts = detect_threats(events)

    alert_types = [
        alert["alert_type"] for alert in alerts
    ]

    assert "BRUTE_FORCE" in alert_types


def test_detect_suspicious_powershell():

    events = [{
        "timestamp": "2026-12-24T09:00:00",
        "event_type": "powershell_suspicious",
        "username": "admin",
        "hostname": "WORKSTATION-01",
        "command": "EncodedCommand"
    }]

    alerts = detect_threats(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "SUSPICIOUS_POWERSHELL"


def test_no_alert_for_normal_login():

    events = [{
        "timestamp": "2026-12-24T09:00:00",
        "event_type": "login_success",
        "username": "user1",
        "hostname": "WORKSTATION-01"
    }]

    alerts = detect_threats(events)

    assert len(alerts) == 0

def test_no_brute_force_outside_time_window():

    events = []

    # Five failed logins spread over 8 minutes
    minutes = [0, 2, 4, 6, 8]

    for minute in minutes:

        events.append({
            "timestamp": f"2026-12-24T09:{minute:02d}:00",
            "event_type": "login_failed",
            "username": "admin",
            "hostname": "WORKSTATION-01"
        })

    alerts = detect_threats(events)

    alert_types = [
        alert["alert_type"] for alert in alerts
    ]

    assert "BRUTE_FORCE" not in alert_types


def test_no_success_alert_before_failed_logins():

    events = [{
        "timestamp": "2026-12-24T09:00:00",
        "event_type": "login_success",
        "username": "admin",
        "hostname": "WORKSTATION-01"
    }]

    # Failed logins happen AFTER the successful login
    for minute in range(1, 6):

        events.append({
            "timestamp": f"2026-12-24T09:0{minute}:00",
            "event_type": "login_failed",
            "username": "admin",
            "hostname": "WORKSTATION-01"
        })

    alerts = detect_threats(events)

    alert_types = [
        alert["alert_type"] for alert in alerts
    ]

    assert "BRUTE_FORCE" in alert_types
    assert "SUCCESS_AFTER_BRUTE_FORCE" not in alert_types
