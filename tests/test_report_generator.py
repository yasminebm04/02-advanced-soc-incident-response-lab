
import json

import src.report_generator as report_generator


def test_generate_json_and_txt_reports(tmp_path, monkeypatch):
    monkeypatch.setattr(
        report_generator,
        "REPORTS_DIR",
        tmp_path
    )

    incidents = [
        {
            "incident_id": "INC-001",
            "username": "admin",
            "severity": "CRITICAL",
            "incident_type": "POTENTIAL_ACCOUNT_COMPROMISE",
            "description": "Potential account compromise detected",
            "related_alerts": 5,
            "risk_score": 95,
            "risk_level": "CRITICAL"
        }
    ]

    alerts = [
        {
            "alert_type": "BRUTE_FORCE",
            "severity": "HIGH",
            "username": "admin",
            "description": "5 failed login attempts within 5 minutes",
            "timestamp": "2026-12-17T09:04:00",
            "mitre": {
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "tactic": "Credential Access"
            }
        }
    ]

    response_plans = [
        {
            "incident_id": "INC-001",
            "username": "admin",
            "severity": "CRITICAL",
            "status": "PENDING",
            "recommended_actions": [
                "Review authentication logs",
                "Reset the user's credentials"
            ]
        }
    ]

    report_generator.generate_reports(
        incidents,
        alerts,
        response_plans
    )

    json_files = list(tmp_path.glob("soc_report_*.json"))
    txt_files = list(tmp_path.glob("soc_report_*.txt"))

    assert len(json_files) == 1
    assert len(txt_files) == 1

    report_data = json.loads(
        json_files[0].read_text(encoding="utf-8")
    )

    assert "generated_at" in report_data
    assert "summary" in report_data
    assert report_data["incidents"] == incidents
    assert report_data["alerts"] == alerts
    assert report_data["response_plans"] == response_plans

    txt_content = txt_files[0].read_text(encoding="utf-8")

    assert "INC-001" in txt_content
    assert "admin" in txt_content
    assert "BRUTE_FORCE" in txt_content
    assert "T1110" in txt_content


def test_generate_reports_with_empty_data(tmp_path, monkeypatch):
    monkeypatch.setattr(
        report_generator,
        "REPORTS_DIR",
        tmp_path
    )

    report_generator.generate_reports([], [], [])

    json_files = list(tmp_path.glob("soc_report_*.json"))
    txt_files = list(tmp_path.glob("soc_report_*.txt"))

    assert len(json_files) == 1
    assert len(txt_files) == 1

    report_data = json.loads(
        json_files[0].read_text(encoding="utf-8")
    )

    assert report_data["incidents"] == []
    assert report_data["alerts"] == []
    assert report_data["response_plans"] == []
