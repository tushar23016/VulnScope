
import json
from pathlib import Path

from config import Config


class SettingsManager:
    """Loads, validates, saves, and applies VulnScope user settings."""

    SETTINGS_DIR = Config.BASE_DIR / "settings"
    SETTINGS_FILE = SETTINGS_DIR / "user_settings.json"

    DEFAULT_SETTINGS = {
        "nmap_path": str(Config.NMAP_PATH),
        "scan_timeout": Config.SCAN_TIMEOUT,
        "database_path": str(Config.DATABASE_PATH),
        "reports_dir": str(Config.REPORTS_DIR),
        "pdf_reports_dir": str(Config.PDF_REPORTS_DIR),
        "csv_reports_dir": str(Config.CSV_REPORTS_DIR),
        "logs_dir": str(Config.LOGS_DIR),
        "log_file": str(Config.LOG_FILE),
    }

    @classmethod
    def get_defaults(cls):
        return cls.DEFAULT_SETTINGS.copy()

    @classmethod
    def validate_settings(cls, settings):
        """Validate settings and return a normalized settings dictionary."""

        if not isinstance(settings, dict):
            raise ValueError("Settings must be a dictionary.")

        validated = cls.get_defaults()
        validated.update(settings)

        nmap_path = str(validated["nmap_path"]).strip()
        if not nmap_path:
            raise ValueError("Nmap executable path cannot be empty.")

        try:
            timeout = int(validated["scan_timeout"])
        except (TypeError, ValueError):
            raise ValueError("Scan timeout must be a valid integer.")

        if not 10 <= timeout <= 3600:
            raise ValueError("Scan timeout must be between 10 and 3600 seconds.")

        validated["nmap_path"] = nmap_path
        validated["scan_timeout"] = timeout

        path_keys = (
            "database_path",
            "reports_dir",
            "pdf_reports_dir",
            "csv_reports_dir",
            "logs_dir",
            "log_file",
        )

        for key in path_keys:
            value = str(validated[key]).strip()
            if not value:
                raise ValueError(f"{key} cannot be empty.")

            validated[key] = str(Path(value))

        return validated

    @classmethod
    def load_settings(cls):
        """Load saved settings, falling back to defaults when unavailable."""

        settings = cls.get_defaults()

        if cls.SETTINGS_FILE.exists():
            try:
                with open(cls.SETTINGS_FILE, "r", encoding="utf-8") as file:
                    saved_settings = json.load(file)

                settings.update(saved_settings)
                settings = cls.validate_settings(settings)

            except (OSError, json.JSONDecodeError, ValueError, TypeError):
                settings = cls.get_defaults()

        cls.apply_settings(settings)
        return settings

    @classmethod
    def save_settings(cls, settings):
        """Validate and save settings, then apply them to Config."""

        validated = cls.validate_settings(settings)

        cls.SETTINGS_DIR.mkdir(parents=True, exist_ok=True)

        temporary_file = cls.SETTINGS_FILE.with_suffix(".tmp")

        try:
            with open(temporary_file, "w", encoding="utf-8") as file:
                json.dump(validated, file, indent=4)

            temporary_file.replace(cls.SETTINGS_FILE)

        except OSError:
            if temporary_file.exists():
                temporary_file.unlink()
            raise

        cls.apply_settings(validated)
        return validated

    @classmethod
    def apply_settings(cls, settings):
        """Apply settings to the existing Config class."""

        settings = cls.validate_settings(settings)

        database_path = Path(settings["database_path"])
        reports_dir = Path(settings["reports_dir"])

        Config.NMAP_PATH = settings["nmap_path"]
        Config.SCAN_TIMEOUT = settings["scan_timeout"]

        Config.DATABASE_PATH = database_path
        Config.DATABASE_DIR = database_path.parent

        Config.REPORTS_DIR = reports_dir
        Config.PDF_REPORTS_DIR = Path(settings["pdf_reports_dir"])
        Config.CSV_REPORTS_DIR = Path(settings["csv_reports_dir"])

        Config.LOGS_DIR = Path(settings["logs_dir"])
        Config.LOG_FILE = Path(settings["log_file"])

    @classmethod
    def reset_settings(cls):
        """Restore and save the original application defaults."""

        defaults = cls.get_defaults()
        return cls.save_settings(defaults)
