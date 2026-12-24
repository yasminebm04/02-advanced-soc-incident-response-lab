
# ==========================================
# ADVANCED SOC - LOG PARSER
# ==========================================

from datetime import datetime


REQUIRED_FIELDS = [
    "timestamp",
    "event_type",
    "username",
    "hostname"
]


def parse_logs(events):

    valid_events = []
    invalid_events = []

    print("\n[+] Starting log parsing...")

    for index, event in enumerate(events):

        # Check if the event is a dictionary
        if not isinstance(event, dict):
            invalid_events.append(event)
            print(f"[!] Event {index + 1}: Invalid format")
            continue

        # Check required fields
        missing_fields = [
            field for field in REQUIRED_FIELDS
            if field not in event or not event[field]
        ]

        if missing_fields:
            invalid_events.append(event)
            print(
                f"[!] Event {index + 1}: "
                f"Missing fields: {missing_fields}"
            )
            continue

        # Validate timestamp
        try:
            datetime.fromisoformat(event["timestamp"])
        except (ValueError, TypeError):
            invalid_events.append(event)
            print(f"[!] Event {index + 1}: Invalid timestamp")
            continue

        # Event is valid
        valid_events.append(event)

    print("\n[+] Parsing completed.")
    print(f"[+] Valid events: {len(valid_events)}")
    print(f"[!] Invalid events: {len(invalid_events)}")

    return valid_events, invalid_events
