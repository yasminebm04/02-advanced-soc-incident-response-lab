
from src.log_parser import parse_logs


def test_parse_valid_event():

    events = [{
        "timestamp": "2026-12-24T09:00:00",
        "event_type": "login_failed",
        "username": "admin",
        "hostname": "WORKSTATION-01"
    }]

    valid, invalid = parse_logs(events)

    assert len(valid) == 1
    assert len(invalid) == 0


def test_parse_invalid_event():

    events = [{
        "timestamp": "invalid-date",
        "event_type": "login_failed",
        "username": "admin",
        "hostname": "WORKSTATION-01"
    }]

    valid, invalid = parse_logs(events)

    assert len(valid) == 0
    assert len(invalid) == 1


def test_parse_missing_field():

    events = [{
        "timestamp": "2026-12-24T09:00:00",
        "event_type": "login_failed",
        "username": "admin"
    }]

    valid, invalid = parse_logs(events)

    assert len(valid) == 0
    assert len(invalid) == 1
