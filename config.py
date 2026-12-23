
import os
from pathlib import Path


class Config:
    # ==========================================
    # PROJECT CONFIGURATION
    # ==========================================

    BASE_DIR = Path(__file__).resolve().parent

    PROJECT_NAME = "VulnScope"
    PROJECT_DESCRIPTION = "Network Vulnerability Assessment System"

    # ==========================================
    # FLASK CONFIGURATION
    # ==========================================

    SECRET_KEY = os.environ.get(
        "SECRET_KEY",
        "vulnscope-development-key-change-before-deployment"
    )

    DEBUG = os.environ.get("FLASK_DEBUG", "True").lower() == "true"

    # ==========================================
    # DATABASE CONFIGURATION
    # ==========================================

    DATABASE_DIR = BASE_DIR / "database"

    DATABASE_PATH = DATABASE_DIR / "vulnscope.db"

    # ==========================================
    # REPORT CONFIGURATION
    # ==========================================

    REPORTS_DIR = BASE_DIR / "reports"

    PDF_REPORTS_DIR = REPORTS_DIR / "pdf"

    CSV_REPORTS_DIR = REPORTS_DIR / "csv"

    # ==========================================
    # LOGGING CONFIGURATION
    # ==========================================

    LOGS_DIR = BASE_DIR / "logs"

    LOG_FILE = LOGS_DIR / "vulnscope.log"

    # ==========================================
    # NMAP CONFIGURATION
    # ==========================================

    NMAP_PATH = os.environ.get("NMAP_PATH", "nmap")

    SCAN_TIMEOUT = 300
