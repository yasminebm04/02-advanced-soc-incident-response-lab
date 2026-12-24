
# ==========================================
# ADVANCED SOC - EVENT NORMALIZER
# ==========================================

from datetime import datetime


def normalize_events(events):

    normalized_events = []

    print("\n[+] Starting event normalization...")

    for event in events:

        normalized_event = event.copy()

        # Normalize timestamp
        normalized_event["timestamp"] = datetime.fromisoformat(
            event["timestamp"]
        ).isoformat()

        # Normalize event type
        normalized_event["event_type"] = (
            event["event_type"].strip().lower()
        )

        # Normalize username
        normalized_event["username"] = (
            event["username"].strip().lower()
        )

        # Normalize hostname
        normalized_event["hostname"] = (
            event["hostname"].strip().upper()
        )

        # Normalize source IP if available
        if "source_ip" in event:
            normalized_event["source_ip"] = (
                event["source_ip"].strip()
            )

        normalized_events.append(normalized_event)

    print(
        f"[+] Normalization completed: "
        f"{len(normalized_events)} events processed"
    )

    return normalized_events
