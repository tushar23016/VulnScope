
from pathlib import Path
import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QFrame,
    QFileDialog,
    QMessageBox,
)

from core.services.settings_manager import SettingsManager
from core.services.scanner import NmapScanner


class SettingsPage(QWidget):

    def __init__(self):
        super().__init__()

        self.settings_manager = SettingsManager()
        self.current_settings = SettingsManager.load_settings()

        self.setup_ui()
        self.load_values()

    def normalize_path(self, path):
        return os.path.normcase(
            str(Path(path).expanduser().resolve())
        )

    # ==================================================
    # MAIN UI
    # ==================================================

    def setup_ui(self):

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 15, 0, 20)
        main_layout.setSpacing(18)

        title = QLabel("Settings")
        title.setObjectName("section_title")

        description = QLabel(
            "Configure application preferences, Nmap and storage locations."
        )
        description.setObjectName("description")
        description.setWordWrap(True)

        main_layout.addWidget(title)
        main_layout.addWidget(description)

        # Nmap configuration
        main_layout.addWidget(
            self.create_nmap_section()
        )

        # Database configuration
        main_layout.addWidget(
            self.create_database_section()
        )

        # Reports configuration
        main_layout.addWidget(
            self.create_reports_section()
        )

        # System configuration
        main_layout.addWidget(
            self.create_system_section()
        )

        # Application information
        main_layout.addWidget(
            self.create_about_section()
        )

        # Action buttons
        main_layout.addWidget(
            self.create_action_section()
        )

        main_layout.addStretch()

    # ==================================================
    # SECTION CARD
    # ==================================================

    def create_card(self, title, description=None):

        card = QFrame()
        card.setObjectName("settings_card")

        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 18, 20, 20)
        layout.setSpacing(13)

        heading = QLabel(title)
        heading.setObjectName("settings_heading")

        layout.addWidget(heading)

        if description:
            desc = QLabel(description)
            desc.setObjectName("description")
            desc.setWordWrap(True)
            layout.addWidget(desc)

        return card, layout

    # ==================================================
    # FORM FIELD
    # ==================================================

    def create_field(self, layout, label_text, widget):

        label = QLabel(label_text)
        label.setObjectName("settings_label")

        layout.addWidget(label)
        layout.addWidget(widget)

    def create_path_field(self, layout, label_text, key):

        row = QHBoxLayout()
        row.setSpacing(8)

        field = QLineEdit()
        field.setObjectName("settings_input")
        field.setMinimumHeight(38)

        browse_button = QPushButton("Browse")
        browse_button.setObjectName("secondary_button")
        browse_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        browse_button.clicked.connect(
            lambda checked=False, k=key:
            self.browse_path(k)
        )

        row.addWidget(field, 1)
        row.addWidget(browse_button)

        self.create_field(layout, label_text, self.wrap_layout(row))

        self.fields[key] = field

    def wrap_layout(self, layout):

        container = QWidget()
        container.setLayout(layout)
        return container

    # ==================================================
    # NMAP SECTION
    # ==================================================

    def create_nmap_section(self):

        self.fields = {}

        card, layout = self.create_card(
            "Nmap Configuration",
            "Configure the Nmap executable and scan execution timeout."
        )

        self.create_path_field(
            layout,
            "Nmap Executable Path",
            "nmap_path"
        )

        timeout_label = QLabel("Scan Timeout (seconds)")
        timeout_label.setObjectName("settings_label")

        self.timeout_input = QSpinBox()
        self.timeout_input.setObjectName("settings_input")
        self.timeout_input.setRange(10, 3600)
        self.timeout_input.setSingleStep(30)
        self.timeout_input.setMinimumHeight(38)

        self.create_field(
            layout,
            "Scan Timeout (seconds)",
            self.timeout_input
        )

        test_row = QHBoxLayout()

        self.test_nmap_button = QPushButton(
            "Test Nmap Installation"
        )
        self.test_nmap_button.setObjectName("secondary_button")
        self.test_nmap_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )
        self.test_nmap_button.clicked.connect(
            self.test_nmap
        )

        self.nmap_status = QLabel(
            "Nmap status not checked."
        )
        self.nmap_status.setObjectName("settings_status")
        self.nmap_status.setWordWrap(True)

        test_row.addWidget(self.test_nmap_button)
        test_row.addWidget(self.nmap_status, 1)

        layout.addLayout(test_row)

        return card

    # ==================================================
    # DATABASE SECTION
    # ==================================================

    def create_database_section(self):

        card, layout = self.create_card(
            "Database Configuration",
            "Configure the location of the VulnScope SQLite database."
        )

        self.create_path_field(
            layout,
            "Database File",
            "database_path"
        )

        return card

    # ==================================================
    # REPORT SECTION
    # ==================================================

    def create_reports_section(self):

        card, layout = self.create_card(
            "Report Storage",
            "Choose where generated reports are stored."
        )

        self.create_path_field(
            layout,
            "Main Reports Directory",
            "reports_dir"
        )

        self.create_path_field(
            layout,
            "PDF Reports Directory",
            "pdf_reports_dir"
        )

        self.create_path_field(
            layout,
            "CSV Reports Directory",
            "csv_reports_dir"
        )

        return card

    # ==================================================
    # SYSTEM SECTION
    # ==================================================

    def create_system_section(self):

        card, layout = self.create_card(
            "System Configuration",
            "Configure application log storage."
        )

        self.create_path_field(
            layout,
            "Logs Directory",
            "logs_dir"
        )

        self.create_path_field(
            layout,
            "Log File",
            "log_file"
        )

        return card

    # ==================================================
    # ABOUT SECTION
    # ==================================================

    def create_about_section(self):

        card, layout = self.create_card(
            "About VulnScope"
        )

        information = [
            ("Application", "VulnScope"),
            ("Description", "Network Vulnerability Assessment System"),
            ("Version", "1.0"),
            ("Scanning Engine", "Nmap"),
            ("Database", "SQLite"),
            ("Framework", "Python + PySide6"),
        ]

        grid = QGridLayout()
        grid.setHorizontalSpacing(30)
        grid.setVerticalSpacing(12)

        for row, (key, value) in enumerate(information):

            name = QLabel(key)
            name.setObjectName("settings_label")

            value_label = QLabel(value)
            value_label.setObjectName("settings_value")
            value_label.setWordWrap(True)

            grid.addWidget(name, row, 0)
            grid.addWidget(value_label, row, 1)

        layout.addLayout(grid)

        return card

    # ==================================================
    # ACTION SECTION
    # ==================================================

    def create_action_section(self):

        card = QFrame()
        card.setObjectName("settings_card")

        layout = QHBoxLayout(card)
        layout.setContentsMargins(18, 15, 18, 15)

        self.message_label = QLabel("")
        self.message_label.setObjectName("settings_status")
        self.message_label.setWordWrap(True)

        self.reset_button = QPushButton(
            "Reset Defaults"
        )
        self.reset_button.setObjectName("secondary_button")
        self.reset_button.clicked.connect(
            self.reset_settings
        )

        self.save_button = QPushButton(
            "Save Settings"
        )
        self.save_button.setObjectName("primary_button")
        self.save_button.clicked.connect(
            self.save_settings
        )

        layout.addWidget(self.message_label, 1)
        layout.addWidget(self.reset_button)
        layout.addWidget(self.save_button)

        return card

    # ==================================================
    # LOAD SETTINGS
    # ==================================================

    def load_values(self):

        settings = self.current_settings

        for key, field in self.fields.items():
            field.setText(str(settings.get(key, "")))

        self.timeout_input.setValue(
            int(settings.get("scan_timeout", 300))
        )

    # ==================================================
    # BROWSE PATH
    # ==================================================

    def browse_path(self, key):

        current_path = self.fields[key].text().strip()

        if key in ("database_path", "log_file"):
            selected_path, _ = QFileDialog.getSaveFileName(
                self,
                "Select File",
                current_path,
                "All Files (*)"
            )
        else:
            selected_path = QFileDialog.getExistingDirectory(
                self,
                "Select Directory",
                current_path
            )

        if selected_path:
            self.fields[key].setText(selected_path)

    # ==================================================
    # COLLECT SETTINGS
    # ==================================================

    def collect_settings(self):

        settings = {}

        for key, field in self.fields.items():
            settings[key] = field.text().strip()

        settings["scan_timeout"] = self.timeout_input.value()

        return settings

    # ==================================================
    # SAVE SETTINGS
    # ==================================================

    def save_settings(self):

        settings = self.collect_settings()

        try:
            # Validate all settings before saving.
            validated = SettingsManager.validate_settings(settings)

            old_database = self.current_settings["database_path"]
            new_database = validated["database_path"]

            # Detect database path changes.
            database_changed = (
                self.normalize_path(old_database)
                != self.normalize_path(new_database)
            )

            if database_changed:

                confirmation = QMessageBox.warning(
                    self,
                    "Database Location Change",
                    "You are changing the VulnScope database location.\n\n"
                    f"Current database:\n{old_database}\n\n"
                    f"New database:\n{new_database}\n\n"
                    "Existing records will NOT be copied automatically.\n"
                    "The original database will remain at its current location.\n\n"
                    "If the new database does not exist, VulnScope may "
                    "initialize a new empty database after restarting.\n\n"
                    "Do you want to continue?",
                    QMessageBox.StandardButton.Yes
                    | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No
                )

                if confirmation != QMessageBox.StandardButton.Yes:
                    return

            # Ensure the selected database directory exists.
            database_path = Path(new_database).expanduser()
            database_path.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            # Save validated settings.
            self.current_settings = SettingsManager.save_settings(
                validated
            )

            self.message_label.setText(
                "Settings saved successfully. Restart VulnScope "
                "to apply configuration changes."
            )

            self.message_label.setStyleSheet(
                "color: #39D98A;"
            )

            QMessageBox.information(
                self,
                "Settings Saved",
                "Your settings have been saved successfully.\n\n"
                "Restart VulnScope to apply the changes."
            )

        except (ValueError, OSError) as error:

            QMessageBox.warning(
                self,
                "Settings Error",
                str(error)
            )

    # ==================================================
    # RESET SETTINGS
    # ==================================================

    def reset_settings(self):

        result = QMessageBox.question(
            self,
            "Reset Settings",
            "Are you sure you want to restore all default settings?",
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )

        if result != QMessageBox.StandardButton.Yes:
            return

        try:
            self.current_settings = SettingsManager.reset_settings()
            self.load_values()

            self.nmap_status.setText(
                "Default settings restored."
            )

            self.message_label.setText(
                "Default settings restored. Restart the application."
            )

            self.message_label.setStyleSheet(
                "color: #39D98A;"
            )

        except (ValueError, OSError) as error:

            QMessageBox.warning(
                self,
                "Reset Error",
                str(error)
            )

    # ==================================================
    # TEST NMAP
    # ==================================================

    def test_nmap(self):

        nmap_path = self.fields["nmap_path"].text().strip()

        if not nmap_path:
            QMessageBox.warning(
                self,
                "Nmap Configuration",
                "Enter the Nmap executable path first."
            )
            return

        original_path = SettingsManager.load_settings()["nmap_path"]
        from config import Config

        original_config_path = Config.NMAP_PATH

        try:
            Config.NMAP_PATH = nmap_path

            scanner = NmapScanner()
            result = scanner.check_nmap()

            if result.get("available"):

                version = result.get("version", "Unknown")
                executable = result.get("executable", nmap_path)

                self.nmap_status.setText(
                    f"Nmap detected: {version} | {executable}"
                )

                self.nmap_status.setStyleSheet(
                    "color: #39D98A;"
                )

            else:

                self.nmap_status.setText(
                    "Nmap was not detected. Check the executable path."
                )

                self.nmap_status.setStyleSheet(
                    "color: #E5A04B;"
                )

        except Exception as error:

            self.nmap_status.setText(
                f"Nmap test failed: {error}"
            )

            self.nmap_status.setStyleSheet(
                "color: #E57373;"
            )

        finally:
            Config.NMAP_PATH = original_config_path
