
# ==========================================
# ADVANCED SOC - REPORT GENERATOR
# ==========================================

import json
from datetime import datetime

from config.settings import REPORTS_DIR


def format_timestamp(timestamp):
    """Format timestamps for readable reports."""

    if not timestamp:
        return "Timestamp unavailable"

    try:
        return datetime.fromisoformat(timestamp).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except (ValueError, TypeError):
        return str(timestamp)


def generate_reports(scored_incidents, mapped_alerts, response_plans):

    print("\n[+] Starting report generation...")

    # Create reports directory if necessary
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # Generate a timestamp for report filenames
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    json_path = REPORTS_DIR / f"soc_report_{timestamp}.json"
    txt_path = REPORTS_DIR / f"soc_report_{timestamp}.txt"

    # Prepare report data
    report_data = {
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "total_incidents": len(scored_incidents),
            "total_alerts": len(mapped_alerts),
            "total_response_plans": len(response_plans)
        },
        "incidents": scored_incidents,
        "alerts": mapped_alerts,
        "response_plans": response_plans
    }

    # Generate JSON report
    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(
            report_data,
            file,
            indent=4,
            ensure_ascii=False
        )

    # Generate TXT report
    with open(txt_path, "w", encoding="utf-8") as file:

        file.write("=" * 60 + "\n")
        file.write("ADVANCED SOC - SECURITY INCIDENT REPORT\n")
        file.write("=" * 60 + "\n\n")

        file.write(
            f"Generated at: {report_data['generated_at']}\n\n"
        )

        # SUMMARY
        file.write("SUMMARY\n")
        file.write("-" * 60 + "\n")
        file.write(
            f"Total incidents: {len(scored_incidents)}\n"
        )
        file.write(
            f"Total alerts: {len(mapped_alerts)}\n"
        )
        file.write(
            f"Response plans: {len(response_plans)}\n\n"
        )

        # INCIDENTS
        file.write("INCIDENTS\n")
        file.write("-" * 60 + "\n")

        for incident in scored_incidents:

            file.write(
                f"\nIncident ID: {incident['incident_id']}\n"
            )
            file.write(
                f"Username: {incident['username']}\n"
            )
            file.write(
                f"Type: {incident['incident_type']}\n"
            )
            file.write(
                f"Risk score: {incident['risk_score']}/100\n"
            )
            file.write(
                f"Risk level: {incident['risk_level']}\n"
            )

        # INVESTIGATION TIMELINE
        file.write("\nINVESTIGATION TIMELINE\n")
        file.write("-" * 60 + "\n")

        sorted_alerts = sorted(
            mapped_alerts,
            key=lambda alert: alert.get("timestamp", "")
        )

        if sorted_alerts:
            for alert in sorted_alerts:

                event_time = format_timestamp(
                    alert.get("timestamp")
                )

                file.write(
                    f"\n[{event_time}] "
                    f"[{alert.get('severity', 'UNKNOWN')}] "
                    f"{alert.get('alert_type', 'UNKNOWN')}\n"
                )
                file.write(
                    f"User: {alert.get('username', 'Unknown')}\n"
                )
                file.write(
                    f"Description: "
                    f"{alert.get('description', 'No description')}\n"
                )
        else:
            file.write("No alerts available for the timeline.\n")

        # SECURITY ALERTS
        file.write("\nSECURITY ALERTS\n")
        file.write("-" * 60 + "\n")

        for alert in mapped_alerts:

            mitre = alert.get("mitre", {})

            file.write(
                f"\n[{alert.get('severity', 'UNKNOWN')}] "
                f"{alert.get('alert_type', 'UNKNOWN')}\n"
            )
            file.write(
                f"Timestamp: "
                f"{format_timestamp(alert.get('timestamp'))}\n"
            )
            file.write(
                f"User: {alert.get('username', 'Unknown')}\n"
            )
            file.write(
                f"Description: "
                f"{alert.get('description', 'No description')}\n"
            )
            file.write(
                f"MITRE: {mitre.get('technique_id') or 'N/A'} "
                f"- {mitre.get('technique_name', 'Unmapped')}\n"
            )

        # RESPONSE PLANS
        file.write("\nRESPONSE PLANS\n")
        file.write("-" * 60 + "\n")

        file.write(
            "NOTE: The following actions are recommendations only. "
            "No automated response actions were executed.\n"
        )

        for plan in response_plans:

            file.write(
                f"\nIncident: {plan['incident_id']}\n"
            )
            file.write(
                f"Username: {plan.get('username', 'Unknown')}\n"
            )
            file.write(
                f"Status: {plan['status']}\n"
            )

            file.write("Recommended actions:\n")

            for index, action in enumerate(
                plan["recommended_actions"], start=1
            ):
                file.write(f"  {index}. {action}\n")

        # FOOTER
        file.write("\n" + "=" * 60 + "\n")
        file.write("END OF REPORT\n")
        file.write("=" * 60 + "\n")

    print("[+] JSON report generated successfully")
    print("[+] TXT report generated successfully")

    return json_path, txt_path
