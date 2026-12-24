
import json

import src.log_collector as log_collector


def test_collect_logs_from_json_files(tmp_path, monkeypatch):
    events = [
        {
            "timestamp": "2026-12-17T09:00:00",
            "event_type": "login_failed",
            "username": "admin",
            "hostname": "WORKSTATION-01"
        }
    ]

    log_file = tmp_path / "authentication_logs.json"
    log_file.write_text(json.dumps(events), encoding="utf-8")

    monkeypatch.setattr(
        log_collector,
        "RAW_DATA_DIR",
        tmp_path
    )

    collected = log_collector.collect_logs()

    assert len(collected) == 1
    assert collected[0]["username"] == "admin"


def test_collect_logs_from_empty_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(
        log_collector,
        "RAW_DATA_DIR",
        tmp_path
    )

    collected = log_collector.collect_logs()

    assert collected == []


def test_ignore_invalid_json_file(tmp_path, monkeypatch):
    log_file = tmp_path / "invalid_logs.json"
    log_file.write_text("{ invalid json", encoding="utf-8")

    monkeypatch.setattr(
        log_collector,
        "RAW_DATA_DIR",
        tmp_path
    )

    collected = log_collector.collect_logs()

    assert collected == []
