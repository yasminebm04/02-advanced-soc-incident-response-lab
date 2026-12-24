
# ==========================================
# ADVANCED SOC - CONFIGURATION
# ==========================================

from pathlib import Path

# Project root directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Data directories
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"

# Reports directory
REPORTS_DIR = BASE_DIR / "reports"

# Security configuration
MAX_FAILED_LOGINS = 5
TIME_WINDOW_MINUTES = 5
CORRELATION_WINDOW_MINUTES = 10

# Suspicious activity configuration
SUSPICIOUS_HOURS_START = 0
SUSPICIOUS_HOURS_END = 5

# Risk levels
RISK_LEVELS = {
    "LOW": (0, 29),
    "MEDIUM": (30, 59),
    "HIGH": (60, 84),
    "CRITICAL": (85, 100)
}

# MITRE ATT&CK configuration
MITRE_ENABLED = True

# Application configuration
APP_NAME = "Advanced SOC & Incident Response Lab"
APP_VERSION = "1.0.0"
