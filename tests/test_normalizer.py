
from src.normalizer import normalize_events


def test_normalize_event_fields():
    events = [
        {
            "timestamp": "2026-12-17T09:00:00",
            "event_type": "LOGIN_FAILED",
            "username": "ADMIN",
            "hostname": "workstation-01",
            "source_ip": " 192.0.2.45 "
        }
    ]

    normalized = normalize_events(events)

    assert normalized[0]["event_type"] == "login_failed"
    assert normalized[0]["username"] == "admin"
    assert normalized[0]["hostname"] == "WORKSTATION-01"
    assert normalized[0]["source_ip"] == "192.0.2.45"


def test_normalize_without_source_ip():
    events = [
        {
            "timestamp": "2026-12-17T09:00:00",
            "event_type": "LOGIN_SUCCESS",
            "username": "USER",
            "hostname": "pc-01"
        }
    ]

    normalized = normalize_events(events)

    assert normalized[0]["username"] == "user"
    assert normalized[0]["hostname"] == "PC-01"
    assert "source_ip" not in normalized[0]


def test_normalize_empty_events():
    normalized = normalize_events([])

    assert normalized == []
