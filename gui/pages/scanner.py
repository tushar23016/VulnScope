
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QComboBox,
    QPushButton,
    QFrame,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QProgressBar,
    QMessageBox,
)

from PySide6.QtCore import Qt

from gui.workers.scan_worker import ScanWorker


class ScannerPage(QWidget):

    def __init__(self):
        super().__init__()

        self.worker = None

        self.setup_ui()
        self.connect_signals()

    # ==================================================
    # UI SETUP
    # ==================================================

    def setup_ui(self):

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 15, 0, 0)
        main_layout.setSpacing(20)

        # ----------------------------------------------
        # PAGE HEADING
        # ----------------------------------------------

        title = QLabel("Network Scanner")
        title.setObjectName("section_title")

        description = QLabel(
            "Discover hosts, open ports, running services "
            "and potential vulnerabilities using Nmap."
        )
        description.setObjectName("description")
        description.setWordWrap(True)

        main_layout.addWidget(title)
        main_layout.addWidget(description)

        # ----------------------------------------------
        # SCAN CONFIGURATION CARD
        # ----------------------------------------------

        config_card = QFrame()
        config_card.setObjectName("scanner_card")

        config_layout = QVBoxLayout(config_card)
        config_layout.setContentsMargins(22, 22, 22, 22)
        config_layout.setSpacing(15)

        config_title = QLabel("Scan Configuration")
        config_title.setObjectName("card_title")

        config_layout.addWidget(config_title)

        # Target IP
        target_label = QLabel("Target IP Address")
        target_label.setObjectName("field_label")

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText(
            "Example: 127.0.0.1"
        )

        config_layout.addWidget(target_label)
        config_layout.addWidget(self.target_input)

        # Port range and scan profile
        options_layout = QHBoxLayout()
        options_layout.setSpacing(20)

        # Port range
        port_layout = QVBoxLayout()

        port_label = QLabel("Port Range")
        port_label.setObjectName("field_label")

        self.port_input = QLineEdit()
        self.port_input.setPlaceholderText(
            "Example: 1-1000"
        )
        self.port_input.setText("1-1000")

        port_layout.addWidget(port_label)
        port_layout.addWidget(self.port_input)

        # Scan profile
        profile_layout = QVBoxLayout()

        profile_label = QLabel("Scan Profile")
        profile_label.setObjectName("field_label")

        self.profile_combo = QComboBox()
        self.profile_combo.addItems([
            "Basic Scan",
            "Service Detection",
            "Quick Scan",
        ])

        profile_layout.addWidget(profile_label)
        profile_layout.addWidget(self.profile_combo)

        options_layout.addLayout(port_layout)
        options_layout.addLayout(profile_layout)

        config_layout.addLayout(options_layout)

        # Scan buttons
        buttons_layout = QHBoxLayout()

        self.start_button = QPushButton("Start Scan")
        self.start_button.setObjectName("primary_button")

        self.stop_button = QPushButton("Stop Scan")
        self.stop_button.setObjectName("secondary_button")
        self.stop_button.setEnabled(False)

        buttons_layout.addWidget(self.start_button)
        buttons_layout.addWidget(self.stop_button)
        buttons_layout.addStretch()

        config_layout.addLayout(buttons_layout)

        main_layout.addWidget(config_card)

        # ----------------------------------------------
        # SCAN SUMMARY
        # ----------------------------------------------

        summary_card = QFrame()
        summary_card.setObjectName("scanner_card")

        summary_layout = QVBoxLayout(summary_card)
        summary_layout.setContentsMargins(22, 18, 22, 18)
        summary_layout.setSpacing(12)

        summary_title = QLabel("Assessment Summary")
        summary_title.setObjectName("card_title")

        summary_layout.addWidget(summary_title)

        summary_values = QHBoxLayout()
        summary_values.setSpacing(20)

        self.open_ports_label = self.create_summary_item(
            "Open Ports",
            "0"
        )

        self.affected_label = self.create_summary_item(
            "Affected",
            "0"
        )

        self.potential_label = self.create_summary_item(
            "Potential",
            "0"
        )

        self.total_findings_label = self.create_summary_item(
            "Total Findings",
            "0"
        )

        summary_values.addWidget(self.open_ports_label)
        summary_values.addWidget(self.affected_label)
        summary_values.addWidget(self.potential_label)
        summary_values.addWidget(self.total_findings_label)

        summary_layout.addLayout(summary_values)

        main_layout.addWidget(summary_card)

        # ----------------------------------------------
        # LOADING INDICATOR
        # ----------------------------------------------

        self.loading_label = QLabel(
            "Running network vulnerability assessment... Please wait."
        )
        self.loading_label.setObjectName("loading_label")
        self.loading_label.setWordWrap(True)

        self.loading_bar = QProgressBar()
        self.loading_bar.setRange(0, 0)
        self.loading_bar.setTextVisible(False)
        self.loading_bar.setFixedHeight(7)
        self.loading_bar.setObjectName("loading_bar")

        self.loading_label.hide()
        self.loading_bar.hide()

        main_layout.addWidget(self.loading_label)
        main_layout.addWidget(self.loading_bar)

        # ----------------------------------------------
        # DISCOVERED SERVICES CARD
        # ----------------------------------------------

        services_card = QFrame()
        services_card.setObjectName("scanner_card")

        services_layout = QVBoxLayout(services_card)
        services_layout.setContentsMargins(22, 22, 22, 22)
        services_layout.setSpacing(15)

        services_header = QHBoxLayout()

        services_title = QLabel("Discovered Services")
        services_title.setObjectName("card_title")

        self.results_count = QLabel("0 services found")
        self.results_count.setObjectName("description")

        services_header.addWidget(services_title)
        services_header.addStretch()
        services_header.addWidget(self.results_count)

        services_layout.addLayout(services_header)

        self.results_table = QTableWidget()
        self.results_table.setColumnCount(6)

        self.results_table.setHorizontalHeaderLabels([
            "Port",
            "Protocol",
            "Service",
            "Product",
            "Version",
            "State",
        ])

        self.configure_table(self.results_table)

        services_layout.addWidget(self.results_table)

        main_layout.addWidget(services_card)

        # ----------------------------------------------
        # VULNERABILITY FINDINGS CARD
        # ----------------------------------------------

        vulnerabilities_card = QFrame()
        vulnerabilities_card.setObjectName("scanner_card")

        vulnerabilities_layout = QVBoxLayout(
            vulnerabilities_card
        )

        vulnerabilities_layout.setContentsMargins(
            22, 22, 22, 22
        )

        vulnerabilities_layout.setSpacing(15)

        vulnerabilities_header = QHBoxLayout()

        vulnerabilities_title = QLabel(
            "Vulnerability Findings"
        )
        vulnerabilities_title.setObjectName("card_title")

        self.vulnerability_count = QLabel(
            "0 findings"
        )
        self.vulnerability_count.setObjectName(
            "description"
        )

        vulnerabilities_header.addWidget(
            vulnerabilities_title
        )

        vulnerabilities_header.addStretch()

        vulnerabilities_header.addWidget(
            self.vulnerability_count
        )

        vulnerabilities_layout.addLayout(
            vulnerabilities_header
        )

        self.vulnerability_table = QTableWidget()
        self.vulnerability_table.setColumnCount(7)

        self.vulnerability_table.setHorizontalHeaderLabels([
            "CVE ID",
            "Product",
            "Port",
            "Match Status",
            "CVSS",
            "Severity",
            "Description",
        ])

        self.configure_table(self.vulnerability_table)

        vulnerabilities_layout.addWidget(
            self.vulnerability_table
        )

        main_layout.addWidget(vulnerabilities_card)

        # ----------------------------------------------
        # SCAN STATUS
        # ----------------------------------------------

        self.scan_status = QLabel(
            "Ready. Enter an authorized target to configure a scan."
        )

        self.scan_status.setObjectName("scanner_status")
        self.scan_status.setWordWrap(True)

        main_layout.addWidget(self.scan_status)

        self.apply_styles()

    # ==================================================
    # UI HELPERS
    # ==================================================

    def create_summary_item(self, title, value):

        container = QFrame()
        container.setObjectName("summary_item")

        layout = QVBoxLayout(container)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(5)

        value_label = QLabel(value)
        value_label.setObjectName("summary_value")
        value_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        title_label = QLabel(title)
        title_label.setObjectName("summary_title")
        title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        layout.addWidget(value_label)
        layout.addWidget(title_label)

        container.value_label = value_label

        return container

    @staticmethod
    def configure_table(table):

        table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )

        table.setAlternatingRowColors(True)

        table.setWordWrap(False)

        table.setHorizontalScrollMode(
            QTableWidget.ScrollMode.ScrollPerPixel
        )

        header = table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        table.verticalHeader().setVisible(False)

        table.setMinimumHeight(180)

    @staticmethod
    def set_table_row(table, row, values):

        for column, value in enumerate(values):

            item = QTableWidgetItem(
                str(value if value is not None else "N/A")
            )

            table.setItem(row, column, item)

    def reset_summary(self):

        self.open_ports_label.value_label.setText("0")
        self.affected_label.value_label.setText("0")
        self.potential_label.value_label.setText("0")
        self.total_findings_label.value_label.setText("0")

    # ==================================================
    # SIGNAL CONNECTIONS
    # ==================================================

    def connect_signals(self):

        self.start_button.clicked.connect(
            self.start_scan
        )

        self.stop_button.clicked.connect(
            self.stop_scan
        )

    # ==================================================
    # START SCAN
    # ==================================================

    def start_scan(self):

        target = self.target_input.text().strip()
        ports = self.port_input.text().strip()

        if not target:

            QMessageBox.warning(
                self,
                "Missing Target",
                "Please enter a target IP address."
            )

            return

        if not ports:

            QMessageBox.warning(
                self,
                "Missing Ports",
                "Please enter a port range."
            )

            return

        if self.worker is not None and self.worker.isRunning():
            return

        # Reset previous results.
        self.results_table.setRowCount(0)

        self.vulnerability_table.setRowCount(0)

        self.results_count.setText("0 services found")

        self.vulnerability_count.setText("0 findings")

        self.reset_summary()

        # Show loading indicator.
        self.loading_label.show()
        self.loading_bar.show()

        # Update controls.
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)

        self.scan_status.setText(
            "Starting network vulnerability assessment..."
        )

        profile = self.profile_combo.currentText()

        # Create worker.
        self.worker = ScanWorker(
            target,
            ports,
            profile
        )

        # Connect signals.
        self.worker.scan_completed.connect(
            self.on_scan_completed
        )

        self.worker.scan_failed.connect(
            self.on_scan_failed
        )

        self.worker.scan_cancelled.connect(
            self.on_scan_cancelled
        )

        self.worker.finished.connect(
            self.on_worker_finished
        )

        self.worker.start()

    # ==================================================
    # SCAN COMPLETED
    # ==================================================

    def on_scan_completed(self, result):

        self.loading_label.hide()
        self.loading_bar.hide()

        # ----------------------------------------------
        # READ ORCHESTRATOR RESPONSE
        # ----------------------------------------------

        services = result.get("services", [])

        vulnerabilities = result.get(
            "vulnerabilities",
            []
        )

        target = result.get("target", "Unknown")

        duration = result.get("scan_duration", 0)

        # ----------------------------------------------
        # DISPLAY DISCOVERED SERVICES
        # ----------------------------------------------

        self.results_table.setRowCount(
            len(services)
        )

        for row, service in enumerate(services):

            values = [
                service.get("port"),
                service.get("protocol"),
                service.get("service"),
                service.get("product"),
                service.get("version"),
                service.get("state"),
            ]

            self.set_table_row(
                self.results_table,
                row,
                values
            )

        self.results_count.setText(
            f"{len(services)} services found"
        )

        # ----------------------------------------------
        # DISPLAY VULNERABILITY FINDINGS
        # ----------------------------------------------

        self.vulnerability_table.setRowCount(
            len(vulnerabilities)
        )

        for row, finding in enumerate(vulnerabilities):

            risk_score = finding.get("risk_score")

            if risk_score is not None:
                risk_score = f"{float(risk_score):.1f}"

            values = [
                finding.get("cve_id"),
                finding.get("product"),
                finding.get("port"),
                finding.get("match_status"),
                risk_score,
                finding.get("severity"),
                finding.get("description"),
            ]

            self.set_table_row(
                self.vulnerability_table,
                row,
                values
            )

            # Keep full description available as tooltip.
            description_item = self.vulnerability_table.item(
                row,
                6
            )

            if description_item:
                description_item.setToolTip(
                    str(finding.get("description") or "")
                )

        self.vulnerability_count.setText(
            f"{len(vulnerabilities)} findings"
        )

        # ----------------------------------------------
        # UPDATE SUMMARY
        # ----------------------------------------------

        affected = result.get(
            "total_affected",
            0
        )

        potential = result.get(
            "total_potential",
            0
        )

        total_findings = result.get(
            "total_vulnerability_findings",
            len(vulnerabilities)
        )

        self.open_ports_label.value_label.setText(
            str(result.get("total_open_ports", len(services)))
        )

        self.affected_label.value_label.setText(
            str(affected)
        )

        self.potential_label.value_label.setText(
            str(potential)
        )

        self.total_findings_label.value_label.setText(
            str(total_findings)
        )

        # ----------------------------------------------
        # UPDATE STATUS
        # ----------------------------------------------

        status_text = (
            f"Assessment completed | "
            f"Target: {target} | "
            f"Duration: {duration} seconds"
        )

        failures = result.get(
            "cve_search_failures",
            []
        )

        if failures:

            status_text += (
                f" | {len(failures)} CVE search failure(s)"
            )

        self.scan_status.setText(status_text)

    # ==================================================
    # SCAN FAILED
    # ==================================================

    def on_scan_failed(self, message):

        self.loading_label.hide()
        self.loading_bar.hide()

        self.scan_status.setText(
            f"Assessment failed: {message}"
        )

        QMessageBox.critical(
            self,
            "Vulnerability Assessment Failed",
            message
        )

    # ==================================================
    # SCAN CANCELLED
    # ==================================================

    def on_scan_cancelled(self):

        self.loading_label.hide()
        self.loading_bar.hide()

        self.results_table.setRowCount(0)

        self.vulnerability_table.setRowCount(0)

        self.results_count.setText(
            "Scan cancelled"
        )

        self.vulnerability_count.setText(
            "0 findings"
        )

        self.reset_summary()

        self.scan_status.setText(
            "Scan cancelled by user."
        )

    # ==================================================
    # WORKER FINISHED
    # ==================================================

    def on_worker_finished(self):

        self.loading_label.hide()
        self.loading_bar.hide()

        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

        self.worker = None

    # ==================================================
    # STOP SCAN
    # ==================================================

    def stop_scan(self):

        if self.worker is None or not self.worker.isRunning():
            return

        self.stop_button.setEnabled(False)

        self.scan_status.setText(
            "Stopping assessment... Please wait."
        )

        self.worker.request_cancel()

    # ==================================================
    # STYLES
    # ==================================================

    def apply_styles(self):

        self.setStyleSheet("""

            #scanner_card {
                background-color: #101B2D;
                border: 1px solid #1D2A3D;
                border-radius: 10px;
            }

            #card_title {
                color: #FFFFFF;
                font-size: 16px;
                font-weight: bold;
            }

            #field_label {
                color: #9AAAC0;
                font-size: 12px;
                font-weight: bold;
            }

            QLineEdit, QComboBox {
                background-color: #09111E;
                color: #FFFFFF;
                border: 1px solid #293B52;
                border-radius: 6px;
                padding: 11px;
                min-height: 20px;
            }

            QLineEdit:focus, QComboBox:focus {
                border: 1px solid #39D98A;
            }

            #primary_button {
                background-color: #19A86B;
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 11px 22px;
                font-weight: bold;
            }

            #primary_button:hover {
                background-color: #22C77D;
            }

            #primary_button:disabled {
                color: #66758A;
                background-color: #182437;
            }

            #secondary_button {
                background-color: #26364B;
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 11px 22px;
            }

            #secondary_button:hover {
                background-color: #344A63;
            }

            #secondary_button:disabled {
                color: #66758A;
                background-color: #182437;
            }

            QTableWidget {
                background-color: #09111E;
                alternate-background-color: #101B2D;
                color: #DCE5F1;
                border: 1px solid #293B52;
                gridline-color: #1D2A3D;
                selection-background-color: #173D34;
                selection-color: #FFFFFF;
            }

            QHeaderView::section {
                background-color: #17263A;
                color: #39D98A;
                padding: 10px;
                border: none;
                font-weight: bold;
            }

            #scanner_status {
                color: #39D98A;
                font-size: 12px;
            }

            #loading_label {
                color: #39D98A;
                font-size: 12px;
                font-weight: bold;
            }

            #loading_bar {
                background-color: #09111E;
                border: none;
                border-radius: 3px;
            }

            #loading_bar::chunk {
                background-color: #39D98A;
                border-radius: 3px;
            }

            #summary_item {
                background-color: #09111E;
                border: 1px solid #293B52;
                border-radius: 8px;
            }

            #summary_value {
                color: #39D98A;
                font-size: 22px;
                font-weight: bold;
            }

            #summary_title {
                color: #9AAAC0;
                font-size: 11px;
                font-weight: bold;
            }

            QComboBox QAbstractItemView {
                background-color: #17263A;
                color: #E6EDF7;
                border: 1px solid #39D98A;
                selection-background-color: #1B6B50;
                selection-color: #FFFFFF;
                padding: 6px;
                outline: none;
            }

            QComboBox QAbstractItemView::item {
                background-color: #17263A;
                color: #E6EDF7;
                padding: 10px;
                min-height: 22px;
            }

            QComboBox QAbstractItemView::item:hover {
                background-color: #214438;
                color: #FFFFFF;
            }

            QComboBox QAbstractItemView::item:selected {
                background-color: #1B6B50;
                color: #FFFFFF;
            }

        """)
