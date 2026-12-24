
# Advanced SOC & Incident Response Lab

A Python-based cybersecurity project simulating a Security Operations Center (SOC) workflow, from security log collection to threat detection, incident correlation, risk assessment and incident response planning.

## Project Overview

This project simulates the work of a junior SOC analyst investigating suspicious activity across multiple security log sources.

It processes authentication, PowerShell and system event logs to identify potential threats, correlate related security alerts, assess incident severity and generate investigation reports.

The laboratory uses fictional security events and is designed for educational and defensive cybersecurity purposes.

## Key Features

- **Log Collection:** Collects security events from multiple JSON files.
- **Log Parsing:** Validates event structures and timestamps.
- **Event Normalization:** Standardizes timestamps, usernames, hostnames and IP addresses.
- **Threat Detection:** Identifies brute-force attempts, suspicious PowerShell activity, successful logins after repeated failures, privilege escalation and account creation.
- **Alert Correlation:** Correlates related alerts to identify potential account compromise.
- **Risk Scoring:** Calculates incident risk scores from 0 to 100.
- **MITRE ATT&CK Mapping:** Maps detected activity to relevant MITRE ATT&CK techniques.
- **Incident Response Planning:** Generates recommended defensive actions.
- **Report Generation:** Produces structured JSON and human-readable TXT reports.
- **Automated Testing:** Uses pytest to validate the main project components.

## Project Architecture

```text
02-advanced-soc-incident-response-lab/
│
├── config/
│   └── settings.py
│
├── data/
│   ├── raw/
│   │   ├── authentication_logs.json
│   │   ├── powershell_logs.json
│   │   └── system_logs.json
│   └── processed/
│
├── src/
│   ├── log_collector.py
│   ├── log_parser.py
│   ├── normalizer.py
│   ├── detection_engine.py
│   ├── correlation_engine.py
│   ├── risk_scoring.py
│   ├── mitre_mapping.py
│   ├── incident_response.py
│   └── report_generator.py
│
├── rules/
│   └── detection_rules.json
│
├── reports/
├── screenshots/
├── tests/
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Detection Capabilities

The detection engine identifies several suspicious behaviors:

| Detection | Description | Severity |
|---|---|---|
| Brute Force | Repeated failed login attempts within a time window | HIGH |
| Successful Login After Brute Force | Successful authentication following repeated failures | CRITICAL |
| Suspicious PowerShell | Detection of suspicious commands such as EncodedCommand and DownloadString | HIGH |
| Privilege Escalation | Identification of privilege escalation events | CRITICAL |
| Account Creation | Detection of newly created accounts | MEDIUM |

### Detection Configuration

- Maximum failed login attempts: 5
- Authentication time window: 5 minutes
- Alert correlation window: 10 minutes
- Suspicious PowerShell commands are checked against a predefined list.

## Alert Correlation

The correlation engine analyzes related security alerts to identify potential account compromise.

For example, the laboratory can correlate:

1. Multiple failed authentication attempts.
2. A successful login after those failures.
3. Suspicious PowerShell activity.
4. Privilege escalation activity.

These events can be grouped into a single potential account compromise incident.

## Risk Assessment

Each incident receives a risk score between 0 and 100.

| Risk Level | Score |
|---|---:|
| LOW | 0–29 |
| MEDIUM | 30–59 |
| HIGH | 60–84 |
| CRITICAL | 85–100 |

The risk scoring engine evaluates the types of alerts associated with an incident.

## MITRE ATT&CK Mapping

Detected activity is associated with relevant MITRE ATT&CK techniques.

| Detection | Technique ID | Technique |
|---|---|---|
| Brute Force | T1110 | Brute Force |
| Successful Login After Brute Force | T1110 | Brute Force |
| Suspicious PowerShell | T1059.001 | PowerShell |
| Account Creation | T1136.001 | Create Account: Local Account |
| Privilege Escalation | Unmapped | Requires Investigation |

Privilege escalation is left unmapped because the simulated event does not provide enough technical context to select a specific MITRE ATT&CK technique reliably.

## Incident Response Planning

When a potential account compromise is identified, the system generates a response plan containing recommended defensive actions, such as:

- Reviewing authentication logs.
- Temporarily disabling the potentially compromised account.
- Resetting user credentials.
- Investigating suspicious PowerShell activity.
- Reviewing recently created accounts.
- Checking for privilege escalation.
- Preserving security logs as evidence.

These actions are recommendations only. The project does not execute real incident response operations.

## Sample Investigation Results

The laboratory includes a simulated security scenario involving suspicious activity against an administrator account.

Example results:

| Metric | Result |
|---|---:|
| Events collected | 10 |
| Valid events | 10 |
| Invalid events | 0 |
| Security alerts | 6 |
| Correlated incidents | 1 |
| Incident risk score | 95/100 |
| Risk level | CRITICAL |
| Response plans | 1 |

The main incident is classified as:

`POTENTIAL_ACCOUNT_COMPROMISE`

## Installation

### Requirements

- Python 3.10 or higher
- pip
- Git (optional)

### 1. Clone the repository

```bash
git clonehttps://github.com/yasminebm04/02-advanced-soc-incident-response-lab.git
cd 02-advanced-soc-incident-response-lab
```

### 2. Create a virtual environment

Windows:

```powershell
python -m venv .venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

## Usage

Run the complete SOC analysis pipeline:

```bash
python main.py
```

The application will:

1. Collect security logs.
2. Parse and validate events.
3. Normalize security data.
4. Detect suspicious activity.
5. Correlate security alerts.
6. Calculate incident risk scores.
7. Map alerts to MITRE ATT&CK.
8. Generate incident response recommendations.
9. Export JSON and TXT reports.

Generated reports are saved in the `reports/` directory.

## Automated Tests

The project uses pytest for automated testing.

Run the test suite:

```bash
python -m pytest -v
```

Current test results:

**29 tests passed.**

The tests cover log collection, parsing, normalization, detection, correlation, risk scoring, MITRE mapping, incident response and report generation.

## Technologies Used

- Python
- JSON
- pytest
- PowerShell
- Git and GitHub
- MITRE ATT&CK Framework

## Project Limitations

This is an educational SOC simulation, not a production-ready SIEM solution.

- Security events are fictional and locally stored.
- No real-time log monitoring is implemented.
- Detection relies on predefined rules.
- No automated containment or remediation is performed.
- MITRE ATT&CK mappings depend on the available event context.

## Disclaimer

This project is developed for educational and defensive cybersecurity purposes only.

All security events and IP addresses used in the laboratory are simulated. No real systems are targeted or modified.

## Author

Cybersecurity & Ethical Hacking Student

Interested in SOC operations, threat detection, incident response and defensive security.

## Screenshots

### Main Execution
![Main Execution](screenshots/main-execution.png)

### SOC Detection Results
![SOC Detection Results](screenshots/main-execution2.png)

### Additional Execution Results
![Additional Execution](screenshots/main-execution3.png)

### Incident Report
![Incident Report](screenshots/incident-reports.png)

### Automated Tests
![Test Results](screenshots/test-results.png)
