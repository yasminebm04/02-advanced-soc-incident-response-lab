
# ==========================================
# ADVANCED SOC - DETECTION ENGINE
# ==========================================

from collections import defaultdict, deque
from datetime import datetime, timedelta

from config.settings import (
    MAX_FAILED_LOGINS,
    TIME_WINDOW_MINUTES
)


SUSPICIOUS_POWERSHELL_COMMANDS = [
    "encodedcommand",
    "downloadstring",
    "invoke-expression",
    "iex"
]


def detect_threats(events):

    alerts = []

    print("\n[+] Starting threat detection...")

    # Sort all events chronologically
    sorted_events = sorted(
        events,
        key=lambda event: datetime.fromisoformat(event["timestamp"])
    )

    # Store recent failed logins for each user
    failed_logins = defaultdict(deque)

    # Track active brute-force episodes
    brute_force_active = defaultdict(bool)
    success_alerted = defaultdict(bool)

    time_window = timedelta(minutes=TIME_WINDOW_MINUTES)

    for event in sorted_events:

        event_type = event["event_type"]
        username = event["username"]
        event_time = datetime.fromisoformat(event["timestamp"])

        # Remove failed attempts outside the time window
        attempts = failed_logins[username]

        while attempts and event_time - datetime.fromisoformat(
            attempts[0]["timestamp"]
        ) > time_window:

            attempts.popleft()

        # Reset the detection state when the attack window expires
        if len(attempts) < MAX_FAILED_LOGINS:

            brute_force_active[username] = False
            success_alerted[username] = False

        # Detection 1: Brute force
        if event_type == "login_failed":

            attempts.append(event)

            if len(attempts) >= MAX_FAILED_LOGINS:

                if not brute_force_active[username]:

                    alerts.append({
                        "alert_type": "BRUTE_FORCE",
                        "severity": "HIGH",
                        "username": username,
                        "description": (
                            f"{len(attempts)} failed login attempts "
                            f"within {TIME_WINDOW_MINUTES} minutes "
                            f"for {username}"
                        ),
                        "timestamp": event["timestamp"]
                    })

                    brute_force_active[username] = True
                    success_alerted[username] = False

        # Detection 2: Successful login after brute force
        elif event_type == "login_success":

            if (
                len(attempts) >= MAX_FAILED_LOGINS
                and brute_force_active[username]
                and not success_alerted[username]
            ):

                alerts.append({
                    "alert_type": "SUCCESS_AFTER_BRUTE_FORCE",
                    "severity": "CRITICAL",
                    "username": username,
                    "description": (
                        f"Successful login after "
                        f"{len(attempts)} failed attempts "
                        f"within {TIME_WINDOW_MINUTES} minutes"
                    ),
                    "timestamp": event["timestamp"]
                })

                success_alerted[username] = True

        # Detection 3: Suspicious PowerShell commands
        elif event_type == "powershell_suspicious":

            command = event.get("command", "").lower()

            if any(
                suspicious in command
                for suspicious in SUSPICIOUS_POWERSHELL_COMMANDS
            ):

                alerts.append({
                    "alert_type": "SUSPICIOUS_POWERSHELL",
                    "severity": "HIGH",
                    "username": username,
                    "description": (
                        f"Suspicious PowerShell command: {command}"
                    ),
                    "timestamp": event["timestamp"]
                })

        # Detection 4: Account creation
        elif event_type == "account_created":

            alerts.append({
                "alert_type": "ACCOUNT_CREATION",
                "severity": "MEDIUM",
                "username": username,
                "description": "New account creation detected",
                "timestamp": event["timestamp"]
            })

        # Detection 5: Privilege escalation
        elif event_type == "privilege_escalation":

            alerts.append({
                "alert_type": "PRIVILEGE_ESCALATION",
                "severity": "CRITICAL",
                "username": username,
                "description": "Privilege escalation event detected",
                "timestamp": event["timestamp"]
            })

    print(
        f"\n[+] Detection completed: "
        f"{len(alerts)} alerts generated"
    )

    return alerts
