
from src.incident_response import generate_response_plan


def test_generate_response_plan_for_account_compromise():
    incidents = [
        {
            "incident_id": "INC-001",
            "username": "admin",
            "severity": "CRITICAL",
            "incident_type": "POTENTIAL_ACCOUNT_COMPROMISE"
        }
    ]

    plans = generate_response_plan(incidents)

    assert len(plans) == 1
    assert plans[0]["incident_id"] == "INC-001"
    assert plans[0]["username"] == "admin"
    assert plans[0]["severity"] == "CRITICAL"
    assert plans[0]["status"] == "PENDING"

    assert "Review authentication logs" in (
        plans[0]["recommended_actions"]
    )
    assert "Reset the user's credentials" in (
        plans[0]["recommended_actions"]
    )


def test_generate_response_plan_for_unknown_incident():
    incidents = [
        {
            "incident_id": "INC-002",
            "username": "user1",
            "severity": "HIGH",
            "incident_type": "UNKNOWN_INCIDENT"
        }
    ]

    plans = generate_response_plan(incidents)

    assert len(plans) == 1
    assert plans[0]["incident_id"] == "INC-002"
    assert plans[0]["status"] == "PENDING"
    assert len(plans[0]["recommended_actions"]) > 0


def test_generate_response_plan_with_no_incidents():
    plans = generate_response_plan([])

    assert plans == []
