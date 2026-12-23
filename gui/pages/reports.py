import logging
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QMessageBox,
    QFrame,
    QFileDialog,
    QSizePolicy,
)

from core.database.models import DatabaseModels
from core.services.report_generator import ReportGenerator


logger = logging.getLogger(__name__)


class ReportsPage(QWidget):
    """Reports page for generating and managing VulnScope scan reports."""

    def __init__(self, database=None, report_generator=None, parent=None):
        super().__init__(parent)

        self.database = database or DatabaseModels()
        self.report_generator = report_generator or ReportGenerator()

        self.completed_scans = []
        self.reports = []

        self.setObjectName("reportsPage")
        self._build_ui()
        self._apply_styles()
        self.refresh_data()

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(18)

        heading = QVBoxLayout()
        title = QLabel("Reports")
        title.setObjectName("pageTitle")

        subtitle = QLabel(
            "Generate, review and manage network vulnerability assessment reports."
        )
        subtitle.setObjectName("pageSubtitle")

        heading.addWidget(title)
        heading.addWidget(subtitle)
        root.addLayout(heading)

        # Summary cards
        cards_layout = QGridLayout()
        cards_layout.setSpacing(14)

        self.total_reports_value = self._create_stat_card(
            cards_layout, 0, "Total Reports"
        )
        self.pdf_reports_value = self._create_stat_card(
            cards_layout, 1, "PDF Reports"
        )
        self.csv_reports_value = self._create_stat_card(
            cards_layout, 2, "CSV Reports"
        )

        root.addLayout(cards_layout)

        # Report generation panel
        generate_panel = QFrame()
        generate_panel.setObjectName("contentPanel")
        generate_layout = QVBoxLayout(generate_panel)
        generate_layout.setContentsMargins(20, 18, 20, 18)
        generate_layout.setSpacing(12)

        generate_title = QLabel("Generate New Report")
        generate_title.setObjectName("sectionTitle")
        generate_layout.addWidget(generate_title)

        description = QLabel(
            "Select a completed scan. VulnScope will use its saved services "
            "and vulnerability findings; no new Nmap scan will be started."
        )
        description.setObjectName("mutedText")
        description.setWordWrap(True)
        generate_layout.addWidget(description)

        controls = QHBoxLayout()
        controls.setSpacing(10)

        self.scan_combo = QComboBox()
        self.scan_combo.setObjectName("reportCombo")
        self.scan_combo.setMinimumHeight(40)
        self.scan_combo.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )

        self.format_combo = QComboBox()
        self.format_combo.setObjectName("reportCombo")
        self.format_combo.addItem("PDF", "pdf")
        self.format_combo.addItem("CSV", "csv")
        self.format_combo.addItem("PDF + CSV", "both")
        self.format_combo.setMinimumHeight(40)

        self.generate_button = QPushButton("Generate Report")
        self.generate_button.setObjectName("primaryButton")
        self.generate_button.setMinimumHeight(40)
        self.generate_button.clicked.connect(self.generate_report)

        controls.addWidget(self.scan_combo, 1)
        controls.addWidget(self.format_combo)
        controls.addWidget(self.generate_button)
        generate_layout.addLayout(controls)

        root.addWidget(generate_panel)

        # History panel
        history_panel = QFrame()
        history_panel.setObjectName("contentPanel")
        history_layout = QVBoxLayout(history_panel)
        history_layout.setContentsMargins(20, 18, 20, 18)
        history_layout.setSpacing(12)

        history_header = QHBoxLayout()
        history_title = QLabel("Report History")
        history_title.setObjectName("sectionTitle")

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setObjectName("secondaryButton")
        self.refresh_button.clicked.connect(self.refresh_data)

        history_header.addWidget(history_title)
        history_header.addStretch()
        history_header.addWidget(self.refresh_button)
        history_layout.addLayout(history_header)

        self.reports_table = QTableWidget(0, 7)
        self.reports_table.setObjectName("reportsTable")
        self.reports_table.setHorizontalHeaderLabels(
            ["Report ID", "Scan ID", "Target", "Format", "Filename", "Generated", "Status"]
        )
        self.reports_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.reports_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.reports_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.reports_table.setAlternatingRowColors(True)
        self.reports_table.verticalHeader().setVisible(False)
        self.reports_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self.reports_table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch
        )
        self.reports_table.setMinimumHeight(280)
        history_layout.addWidget(self.reports_table)

        actions = QHBoxLayout()
        self.open_button = QPushButton("Open Report")
        self.open_button.setObjectName("secondaryButton")
        self.open_button.clicked.connect(self.open_selected_report)

        self.folder_button = QPushButton("Open Containing Folder")
        self.folder_button.setObjectName("secondaryButton")
        self.folder_button.clicked.connect(self.open_report_folder)

        self.history_filter = QComboBox()
        self.history_filter.addItem("All Formats", None)
        self.history_filter.addItem("PDF Only", "pdf")
        self.history_filter.addItem("CSV Only", "csv")
        self.history_filter.currentIndexChanged.connect(self._apply_history_filter)

        actions.addWidget(self.open_button)
        actions.addWidget(self.folder_button)
        actions.addStretch()
        actions.addWidget(QLabel("Filter:"))
        actions.addWidget(self.history_filter)
        history_layout.addLayout(actions)

        root.addWidget(history_panel, 1)

        self.status_label = QLabel("Ready.")
        self.status_label.setObjectName("statusText")
        root.addWidget(self.status_label)

    def _create_stat_card(self, layout, column, label_text):
        card = QFrame()
        card.setObjectName("statCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(16, 14, 16, 14)
        card_layout.setSpacing(6)

        value = QLabel("0")
        value.setObjectName("statValue")

        label = QLabel(label_text)
        label.setObjectName("statLabel")

        card_layout.addWidget(value)
        card_layout.addWidget(label)
        layout.addWidget(card, 0, column)
        return value

    def _apply_styles(self):
        self.setStyleSheet("""
            QWidget#reportsPage {
                background-color: #070D19;
                color: #E6EDF7;
            }
            QLabel#pageTitle {
                color: #F3F7FC;
                font-size: 25px;
                font-weight: 700;
            }
            QLabel#pageSubtitle, QLabel#mutedText {
                color: #91A0B5;
                font-size: 12px;
            }
            QFrame#contentPanel, QFrame#statCard {
                background-color: #101B2D;
                border: 1px solid #20304A;
                border-radius: 10px;
            }
            QLabel#sectionTitle {
                color: #F0F5FC;
                font-size: 15px;
                font-weight: 650;
            }
            QLabel#statValue {
                color: #39D98A;
                font-size: 25px;
                font-weight: 700;
            }
            QLabel#statLabel, QLabel#statusText {
                color: #91A0B5;
                font-size: 11px;
            }
            QComboBox#reportCombo, QComboBox {
                background-color: #09111E;
                color: #E6EDF7;
                border: 1px solid #2A3B55;
                border-radius: 6px;
                padding: 7px 10px;
                min-width: 105px;
            }
            QComboBox QAbstractItemView {
                background-color: #101B2D;
                color: #E6EDF7;
                selection-background-color: #1D6045;
            }
            QPushButton {
                border-radius: 6px;
                padding: 9px 14px;
                font-weight: 600;
            }
            QPushButton#primaryButton {
                background-color: #39D98A;
                color: #07131A;
                border: none;
            }
            QPushButton#primaryButton:hover {
                background-color: #58E6A1;
            }
            QPushButton#primaryButton:disabled {
                background-color: #315C49;
                color: #A8B7B0;
            }
            QPushButton#secondaryButton {
                background-color: #17263B;
                color: #DCE7F5;
                border: 1px solid #2A3B55;
            }
            QPushButton#secondaryButton:hover {
                background-color: #20344F;
            }
            QTableWidget#reportsTable {
                background-color: #09111E;
                alternate-background-color: #0D1828;
                color: #DCE7F5;
                gridline-color: #20304A;
                border: 1px solid #20304A;
                border-radius: 6px;
                selection-background-color: #174B39;
                selection-color: #FFFFFF;
            }
            QHeaderView::section {
                background-color: #142238;
                color: #AFC0D5;
                padding: 9px 7px;
                border: none;
                border-bottom: 1px solid #2A3B55;
                font-weight: 650;
            }
        """)

    # ------------------------------------------------------------------
    # DATA
    # ------------------------------------------------------------------

    def refresh_data(self):
        """Reload completed scans, report history and summary cards."""
        try:
            self.completed_scans = self.database.get_scan_history(
                status="completed", limit=500, offset=0
            )
            self.reports = self.database.get_reports()

            self._populate_scan_selector()
            self._update_summary_cards()
            self._populate_reports_table(self.reports)

            self.status_label.setText(
                f"Loaded {len(self.completed_scans)} completed scans "
                f"and {len(self.reports)} reports."
            )
        except Exception as error:
            logger.exception("Unable to load report data.")
            self.status_label.setText("Unable to load report data.")
            QMessageBox.critical(
                self,
                "Reports Error",
                f"Could not load report information:\n{error}",
            )

    def _populate_scan_selector(self):
        previous_scan_id = self.scan_combo.currentData()
        self.scan_combo.clear()

        for scan in self.completed_scans:
            scan_id = scan.get("id")
            target = scan.get("target", "Unknown target")
            completed = scan.get("completed_at") or scan.get("created_at") or "Unknown date"
            label = f"Scan #{scan_id}  |  {target}  |  {completed}"
            self.scan_combo.addItem(label, scan_id)

        if previous_scan_id is not None:
            index = self.scan_combo.findData(previous_scan_id)
            if index >= 0:
                self.scan_combo.setCurrentIndex(index)

        self.generate_button.setEnabled(self.scan_combo.count() > 0)

    def _update_summary_cards(self):
        total = len(self.reports)
        pdf_count = sum(1 for item in self.reports if item.get("report_type") == "pdf")
        csv_count = sum(1 for item in self.reports if item.get("report_type") == "csv")

        self.total_reports_value.setText(str(total))
        self.pdf_reports_value.setText(str(pdf_count))
        self.csv_reports_value.setText(str(csv_count))

    def _populate_reports_table(self, reports):
        self.reports_table.setRowCount(0)

        for report in reports:
            scan = self.database.get_scan(report.get("scan_id"))
            target = scan.get("target", "N/A") if scan else "N/A"

            values = [
                report.get("id", ""),
                report.get("scan_id", ""),
                target,
                str(report.get("report_type", "")).upper(),
                report.get("filename", ""),
                report.get("generated_at", ""),
                report.get("status", ""),
            ]

            row = self.reports_table.rowCount()
            self.reports_table.insertRow(row)

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value if value is not None else ""))
                item.setTextAlignment(
                    Qt.AlignmentFlag.AlignVCenter
                    | (Qt.AlignmentFlag.AlignLeft if column in (2, 4, 5) else Qt.AlignmentFlag.AlignCenter)
                )
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, report.get("filepath"))
                self.reports_table.setItem(row, column, item)

        self.reports_table.resizeRowsToContents()
        self._apply_history_filter()

    def _apply_history_filter(self):
        selected_type = self.history_filter.currentData()
        for row in range(self.reports_table.rowCount()):
            type_item = self.reports_table.item(row, 3)
            row_type = type_item.text().lower() if type_item else ""
            self.reports_table.setRowHidden(
                row, selected_type is not None and row_type != selected_type
            )

    # ------------------------------------------------------------------
    # REPORT GENERATION
    # ------------------------------------------------------------------

    def generate_report(self):
        scan_id = self.scan_combo.currentData()
        report_type = self.format_combo.currentData()

        if scan_id is None:
            QMessageBox.warning(
                self, "Select Scan", "There are no completed scans available."
            )
            return

        scan = self.database.get_scan(scan_id)
        if not scan or scan.get("status") != "completed":
            QMessageBox.warning(
                self,
                "Invalid Scan",
                "The selected scan is not available or is not completed.",
            )
            self.refresh_data()
            return

        self.generate_button.setEnabled(False)
        self.status_label.setText(f"Generating report for scan #{scan_id}...")

        try:
            services = self.database.get_services(scan_id=scan_id)
            findings = self.database.get_scan_vulnerabilities(scan_id)

            # Map database column names to the ReportGenerator's expected keys.
            report_services = [
                {
                    "port": service.get("port"),
                    "protocol": service.get("protocol"),
                    "service": service.get("service_name"),
                    "product": service.get("product"),
                    "version": service.get("version"),
                    "original_version": service.get("original_version"),
                    "state": service.get("state"),
                }
                for service in services
            ]

            report_findings = [
                {
                    "cve_id": finding.get("cve_id"),
                    "product": finding.get("product"),
                    "version": finding.get("version"),
                    "description": finding.get("description"),
                    "risk_score": (
                        finding.get("risk_score")
                        if finding.get("risk_score") is not None
                        else finding.get("cvss_score")
                    ),
                    "severity": finding.get("severity"),
                    "match_status": finding.get("match_status"),
                    "assessment_status": finding.get("assessment_status"),
                }
                for finding in findings
            ]

            scan_data = {
                "target": scan.get("target"),
                "hostname": scan.get("hostname"),
                "status": scan.get("status"),
                "scan_type": scan.get("scan_type"),
                "port_range": scan.get("port_range"),
                "scan_duration": scan.get("scan_duration"),
                "services": report_services,
            }

            generated = []
            formats = ("pdf", "csv") if report_type == "both" else (report_type,)

            for output_format in formats:
                if output_format == "pdf":
                    result = self.report_generator.generate_pdf(
                        scan_data, report_findings
                    )
                else:
                    result = self.report_generator.generate_csv(
                        scan_data, report_findings
                    )

                if not result.get("success"):
                    raise RuntimeError(
                        result.get("message", f"{output_format.upper()} generation failed.")
                    )

                self.database.create_report(
                    scan_id=scan_id,
                    report_type=output_format,
                    filename=result["filename"],
                    filepath=result["filepath"],
                )
                generated.append(result)

            names = "\n".join(item["filename"] for item in generated)
            self.status_label.setText(
                f"Successfully generated {len(generated)} report(s) for scan #{scan_id}."
            )
            QMessageBox.information(
                self,
                "Report Generated",
                f"Report generation completed successfully:\n\n{names}",
            )
            self.refresh_data()

        except Exception as error:
            logger.exception("Report generation failed for scan %s.", scan_id)
            self.status_label.setText("Report generation failed.")
            QMessageBox.critical(
                self,
                "Report Generation Failed",
                f"Unable to generate the selected report:\n{error}",
            )
        finally:
            self.generate_button.setEnabled(self.scan_combo.count() > 0)

    # ------------------------------------------------------------------
    # FILE ACTIONS
    # ------------------------------------------------------------------

    def _selected_report_filepath(self):
        row = self.reports_table.currentRow()
        if row < 0:
            return None

        item = self.reports_table.item(row, 0)
        if item is None:
            return None

        return item.data(Qt.ItemDataRole.UserRole)

    def open_selected_report(self):
        filepath = self._selected_report_filepath()
        if not filepath:
            QMessageBox.information(
                self, "Select Report", "Select a report from the history table first."
            )
            return

        path = Path(filepath)
        if not path.is_file():
            QMessageBox.warning(
                self,
                "File Not Found",
                f"The report file could not be found:\n{path}",
            )
            return

        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.resolve()))):
            QMessageBox.warning(
                self, "Open Failed", "Windows could not open this report file."
            )

    def open_report_folder(self):
        filepath = self._selected_report_filepath()
        if not filepath:
            QMessageBox.information(
                self, "Select Report", "Select a report from the history table first."
            )
            return

        folder = Path(filepath).parent
        if not folder.is_dir():
            QMessageBox.warning(
                self,
                "Folder Not Found",
                f"The report directory could not be found:\n{folder}",
            )
            return

        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder.resolve())))
