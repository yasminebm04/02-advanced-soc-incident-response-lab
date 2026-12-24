
# ==========================================
# ADVANCED SOC - LOG COLLECTOR
# ==========================================

import json
from pathlib import Path

from config.settings import RAW_DATA_DIR


def collect_logs():
    """
    Collect security events from JSON files.
    """

    collected_events = []

    print("\n[+] Starting log collection...")

    # Find all JSON files in the raw data directory
    log_files = list(RAW_DATA_DIR.glob("*.json"))

    if not log_files:
        print("[!] No log files found.")
        return collected_events

    for log_file in log_files:

        try:
            with open(log_file, "r", encoding="utf-8") as file:
                events = json.load(file)

            if not isinstance(events, list):
                print(f"[!] Invalid format in {log_file.name}")
                continue

            collected_events.extend(events)

            print(
                f"[+] {log_file.name}: "
                f"{len(events)} events collected"
            )

        except json.JSONDecodeError:
            print(f"[!] Invalid JSON file: {log_file.name}")

        except OSError as error:
            print(f"[!] Unable to read {log_file.name}: {error}")

    print(
        f"\n[+] Total events collected: "
        f"{len(collected_events)}"
    )

    return collected_events
