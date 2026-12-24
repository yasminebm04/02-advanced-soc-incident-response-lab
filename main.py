
# ==========================================
# ADVANCED SOC - MAIN APPLICATION
# ==========================================

from config.settings import (
    APP_NAME,
    APP_VERSION,
    MAX_FAILED_LOGINS,
    TIME_WINDOW_MINUTES,
    RISK_LEVELS
)

from src.log_collector import collect_logs
from src.log_parser import parse_logs
from src.normalizer import normalize_events
from src.detection_engine import detect_threats
from src.correlation_engine import correlate_alerts
from src.risk_scoring import calculate_risk_score
from src.mitre_mapping import map_alerts_to_mitre
from src.incident_response import generate_response_plan
from src.report_generator import generate_reports

def main():

    print("=" * 55)
    print(f"       {APP_NAME}")
    print("=" * 55)

    print(f"\nVersion: {APP_VERSION}")

    print("\n[+] Security Configuration")
    print(f"Maximum failed logins: {MAX_FAILED_LOGINS}")
    print(f"Time window: {TIME_WINDOW_MINUTES} minutes")

    print("\n[+] Risk Classification")

    for level, scores in RISK_LEVELS.items():
        print(f"{level}: {scores[0]} - {scores[1]}")

    # Step 1: Collect security logs
    events = collect_logs()

    # Step 2: Parse collected events
    valid_events, invalid_events = parse_logs(events)
        # Step 3: Normalize valid events
    normalized_events = normalize_events(valid_events)

    print("\n[+] Events ready for threat analysis:")
    print(f"Normalized events: {len(normalized_events)}")
    print(f"Invalid events: {len(invalid_events)}")

        # Step 4: Detect security threats
    alerts = detect_threats(normalized_events)

    print("\n[+] Security Alerts")

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['alert_type']} | "
            f"User: {alert['username']} | "
            f"{alert['description']}"
        )

            # Step 5: Correlate security alerts
    incidents = correlate_alerts(alerts)

    print("\n[+] Correlated Security Incidents")

    for incident in incidents:
        print(
            f"[{incident['severity']}] "
            f"{incident['incident_id']} | "
            f"{incident['incident_type']} | "
            f"User: {incident['username']} | "
            f"Related alerts: {incident['related_alerts']}"
        
        )
            # Step 6: Calculate incident risk scores
    scored_incidents = calculate_risk_score(
        incidents,
        alerts
    )

    print("\n[+] Final Risk Assessment")

    for incident in scored_incidents:
        print(
            f"{incident['incident_id']} | "
            f"User: {incident['username']} | "
            f"Score: {incident['risk_score']}/100 | "
            f"Risk: {incident['risk_level']}"
        )
            # Step 7: Map alerts to MITRE ATT&CK
    mapped_alerts = map_alerts_to_mitre(alerts)

    print("\n[+] MITRE ATT&CK Analysis")

    for alert in mapped_alerts:

        mitre = alert["mitre"]

        print(
            f"{alert['alert_type']} | "
            f"{mitre['technique_id'] or 'N/A'} | "
            f"{mitre['technique_name']} | "
            f"Tactic: {mitre['tactic']}"
        )
            # Step 8: Generate incident response plans
    response_plans = generate_response_plan(
        scored_incidents
    )

    print("\n[+] Incident Response Plans")

    for plan in response_plans:

        print(
            f"\nIncident: {plan['incident_id']} | "
            f"User: {plan['username']} | "
            f"Severity: {plan['severity']}"
        )

        print(f"Status: {plan['status']}")
        print("Recommended actions:")

        for index, action in enumerate(
            plan["recommended_actions"], start=1
        ):
            print(f"  {index}. {action}")

                # Step 9: Generate security reports
    json_report, txt_report = generate_reports(
        scored_incidents,
        mapped_alerts,
        response_plans
    )

    print("\n[+] Generated Reports")
    print(f"JSON: {json_report}")
    print(f"TXT: {txt_report}")


if __name__ == "__main__":
    main()
