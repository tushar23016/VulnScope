import logging

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QComboBox,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QMessageBox,
    QFrame,
    QDialog,
    QFormLayout,
    QTextBrowser,
    QDialogButtonBox,
)

from core.database.models import DatabaseModels


logger = logging.getLogger(__name__)


class ScanHistoryPage(QWidget):
    """Browse completed and unsuccessful VulnScope scan records."""

    def __init__(self, database=None, parent=None):
        super().__init__(parent)

        self.database = database or DatabaseModels()
        self.scans = []

        self.setObjectName("scanHistoryPage")
        self._build_ui()
        self._apply_styles()
        self.refresh_history()

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 24)
        root.setSpacing(16)

        heading = QVBoxLayout()
        title = QLabel("Scan History")
        title.setObjectName("pageTitle")

        subtitle = QLabel(
            "Review previous network scans, their results and assessment details."
        )
        subtitle.setObjectName("pageSubtitle")

        heading.addWidget(title)
        heading.addWidget(subtitle)
        root.addLayout(heading)

        stats = QGridLayout()
        stats.setSpacing(12)

        self.total_value = self._create_stat_card(stats, 0, "Total Scans")
        self.completed_value = self._create_stat_card(stats, 1, "Completed")
        self.failed_value = self._create_stat_card(stats, 2, "Failed")
        self.cancelled_value = self._create_stat_card(stats, 3, "Cancelled")
        root.addLayout(stats)

        panel = QFrame()
        panel.setObjectName("contentPanel")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(18, 16, 18, 16)
        panel_layout.setSpacing(12)

        toolbar = QHBoxLayout()

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search target IP or hostname...")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self.apply_filters)

        self.status_filter = QComboBox()
        self.status_filter.addItem("All Statuses", None)
        self.status_filter.addItem("Completed", "completed")
        self.status_filter.addItem("Failed", "failed")
        self.status_filter.addItem("Cancelled", "cancelled")
        self.status_filter.addItem("Running", "running")
        self.status_filter.addItem("Pending", "pending")
        self.status_filter.currentIndexChanged.connect(self.apply_filters)

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setObjectName("secondaryButton")
        self.refresh_button.clicked.connect(self.refresh_history)

        toolbar.addWidget(self.search_input, 1)
        toolbar.addWidget(self.status_filter)
        toolbar.addWidget(self.refresh_button)
        panel_layout.addLayout(toolbar)

        self.scans_table = QTableWidget(0, 8)
        self.scans_table.setObjectName("historyTable")
        self.scans_table.setHorizontalHeaderLabels([
            "Scan ID",
            "Target",
            "Hostname",
            "Status",
            "Scan Type",
            "Port Range",
            "Duration",
            "Completed At",
        ])
        self.scans_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.scans_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.scans_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.scans_table.setAlternatingRowColors(True)
        self.scans_table.verticalHeader().setVisible(False)
        header = self.scans_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.scans_table.setMinimumHeight(340)
        self.scans_table.doubleClicked.connect(self.show_selected_details)
        panel_layout.addWidget(self.scans_table, 1)

        footer = QHBoxLayout()
        self.result_count = QLabel("0 scans")
        self.result_count.setObjectName("mutedText")

        self.details_button = QPushButton("View Scan Details")
        self.details_button.setObjectName("primaryButton")
        self.details_button.clicked.connect(self.show_selected_details)

        footer.addWidget(self.result_count)
        footer.addStretch()
        footer.addWidget(self.details_button)
        panel_layout.addLayout(footer)

        root.addWidget(panel, 1)

        self.status_label = QLabel("Ready.")
        self.status_label.setObjectName("statusText")
        root.addWidget(self.status_label)

    def _create_stat_card(self, layout, column, label_text):
        card = QFrame()
        card.setObjectName("statCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(14, 12, 14, 12)
        card_layout.setSpacing(5)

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
            QWidget#scanHistoryPage {
                background-color: #070D19;
                color: #E6EDF7;
            }
            QLabel#pageTitle {
                color: #F3F7FC;
                font-size: 24px;
                font-weight: 700;
            }
            QLabel#pageSubtitle, QLabel#mutedText, QLabel#statusText {
                color: #91A0B5;
                font-size: 11px;
            }
            QFrame#contentPanel, QFrame#statCard {
                background-color: #101B2D;
                border: 1px solid #20304A;
                border-radius: 9px;
            }
            QLabel#statValue {
                color: #39D98A;
                font-size: 23px;
                font-weight: 700;
            }
            QLabel#statLabel {
                color: #91A0B5;
                font-size: 11px;
            }
            QLineEdit, QComboBox {
                background-color: #09111E;
                color: #E6EDF7;
                border: 1px solid #2A3B55;
                border-radius: 6px;
                padding: 8px 10px;
                min-height: 22px;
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
            QPushButton#secondaryButton {
                background-color: #17263B;
                color: #DCE7F5;
                border: 1px solid #2A3B55;
            }
            QPushButton#secondaryButton:hover {
                background-color: #20344F;
            }
            QTableWidget#historyTable {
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
            QDialog {
                background-color: #0B1422;
                color: #E6EDF7;
            }
            QTextBrowser {
                background-color: #09111E;
                color: #DCE7F5;
                border: 1px solid #20304A;
                border-radius: 6px;
                padding: 8px;
            }
        """)

    # ------------------------------------------------------------------
    # DATA AND FILTERING
    # ------------------------------------------------------------------

    def refresh_history(self):
        try:
            self.scans = self.database.get_scan_history(
                limit=500, offset=0
            )
            self._update_statistics()
            self.apply_filters()
            self.status_label.setText(
                f"Loaded {len(self.scans)} scan records."
            )
        except Exception as error:
            logger.exception("Unable to load scan history.")
            self.status_label.setText("Unable to load scan history.")
            QMessageBox.critical(
                self,
                "Scan History Error",
                f"Could not load scan history:\n{error}",
            )

    def _update_statistics(self):
        self.total_value.setText(str(len(self.scans)))
        self.completed_value.setText(
            str(sum(1 for scan in self.scans if scan.get("status") == "completed"))
        )
        self.failed_value.setText(
            str(sum(1 for scan in self.scans if scan.get("status") == "failed"))
        )
        self.cancelled_value.setText(
            str(sum(1 for scan in self.scans if scan.get("status") == "cancelled"))
        )

    def apply_filters(self):
        search = self.search_input.text().strip().lower()
        selected_status = self.status_filter.currentData()

        visible_scans = []
        for scan in self.scans:
            status = str(scan.get("status") or "").lower()
            target = str(scan.get("target") or "").lower()
            hostname = str(scan.get("hostname") or "").lower()

            if selected_status and status != selected_status:
                continue

            if search and search not in target and search not in hostname:
                continue

            visible_scans.append(scan)

        self._populate_table(visible_scans)
        self.result_count.setText(
            f"{len(visible_scans)} of {len(self.scans)} scans"
        )

    def _populate_table(self, scans):
        self.scans_table.setRowCount(0)

        for scan in scans:
            duration = scan.get("scan_duration")
            duration_text = (
                f"{float(duration):.2f} sec"
                if duration is not None else "N/A"
            )

            values = [
                scan.get("id", ""),
                scan.get("target", "N/A"),
                scan.get("hostname") or "N/A",
                str(scan.get("status") or "unknown").upper(),
                scan.get("scan_type") or "N/A",
                scan.get("port_range") or "N/A",
                duration_text,
                scan.get("completed_at") or scan.get("started_at") or "N/A",
            ]

            row = self.scans_table.rowCount()
            self.scans_table.insertRow(row)

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setTextAlignment(
                    Qt.AlignmentFlag.AlignVCenter
                    | (
                        Qt.AlignmentFlag.AlignLeft
                        if column in (1, 2, 4, 7)
                        else Qt.AlignmentFlag.AlignCenter
                    )
                )
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, scan.get("id"))
                self.scans_table.setItem(row, column, item)

        self.scans_table.resizeRowsToContents()

    # ------------------------------------------------------------------
    # SCAN DETAILS
    # ------------------------------------------------------------------

    def _selected_scan_id(self):
        row = self.scans_table.currentRow()
        if row < 0:
            return None
        item = self.scans_table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def show_selected_details(self):
        scan_id = self._selected_scan_id()
        if scan_id is None:
            QMessageBox.information(
                self, "Select Scan", "Select a scan record first."
            )
            return

        try:
            scan = self.database.get_scan(scan_id)
            if not scan:
                QMessageBox.warning(
                    self, "Scan Not Found", "The selected scan record no longer exists."
                )
                self.refresh_history()
                return

            services = self.database.get_services(scan_id=scan_id)
            findings = self.database.get_scan_vulnerabilities(scan_id)

            lines = [
                f"<h2>Scan #{scan_id}</h2>",
                "<h3>Scan Information</h3>",
                f"<b>Target:</b> {self._escape(scan.get('target'))}<br>",
                f"<b>Hostname:</b> {self._escape(scan.get('hostname') or 'N/A')}<br>",
                f"<b>Status:</b> {self._escape(scan.get('status'))}<br>",
                f"<b>Scan Type:</b> {self._escape(scan.get('scan_type') or 'N/A')}<br>",
                f"<b>Port Range:</b> {self._escape(scan.get('port_range') or 'N/A')}<br>",
                f"<b>Duration:</b> {self._escape(scan.get('scan_duration') if scan.get('scan_duration') is not None else 'N/A')} seconds<br>",
                f"<b>Started:</b> {self._escape(scan.get('started_at') or 'N/A')}<br>",
                f"<b>Completed:</b> {self._escape(scan.get('completed_at') or 'N/A')}<br>",
            ]

            if scan.get("error_message"):
                lines.extend([
                    "<h3>Scan Error</h3>",
                    f"<p>{self._escape(scan.get('error_message'))}</p>",
                ])

            lines.extend([
                "<h3>Discovered Services</h3>",
                f"<p>Total services: {len(services)}</p>",
            ])

            if services:
                lines.append(
                    "<table width='100%' cellspacing='0' cellpadding='5' "
                    "border='1'><tr><th>Port</th><th>Protocol</th>"
                    "<th>Service</th><th>Product</th><th>Version</th>"
                    "<th>State</th></tr>"
                )
                for service in services:
                    version = service.get("original_version") or service.get("version")
                    lines.append(
                        "<tr>"
                        f"<td>{self._escape(service.get('port'))}</td>"
                        f"<td>{self._escape(service.get('protocol'))}</td>"
                        f"<td>{self._escape(service.get('service_name'))}</td>"
                        f"<td>{self._escape(service.get('product'))}</td>"
                        f"<td>{self._escape(version)}</td>"
                        f"<td>{self._escape(service.get('state'))}</td>"
                        "</tr>"
                    )
                lines.append("</table>")
            else:
                lines.append("<p>No services were recorded for this scan.</p>")

            lines.extend([
                "<h3>Vulnerability Findings</h3>",
                f"<p>Total findings: {len(findings)}</p>",
            ])

            if findings:
                lines.append(
                    "<table width='100%' cellspacing='0' cellpadding='5' "
                    "border='1'><tr><th>CVE</th><th>Product</th>"
                    "<th>Port</th><th>Severity</th><th>Match</th>"
                    "<th>Risk</th></tr>"
                )
                for finding in findings:
                    lines.append(
                        "<tr>"
                        f"<td>{self._escape(finding.get('cve_id'))}</td>"
                        f"<td>{self._escape(finding.get('product'))}</td>"
                        f"<td>{self._escape(finding.get('port'))}</td>"
                        f"<td>{self._escape(finding.get('severity'))}</td>"
                        f"<td>{self._escape(finding.get('match_status'))}</td>"
                        f"<td>{self._escape(finding.get('risk_score'))}</td>"
                        "</tr>"
                    )
                lines.append("</table>")
            else:
                lines.append("<p>No vulnerability findings were recorded.</p>")

            dialog = QDialog(self)
            dialog.setWindowTitle(f"Scan Details | Scan #{scan_id}")
            dialog.resize(900, 700)

            layout = QVBoxLayout(dialog)
            browser = QTextBrowser()
            browser.setOpenExternalLinks(True)
            browser.setHtml("".join(lines))
            layout.addWidget(browser)

            buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
            buttons.rejected.connect(dialog.reject)
            buttons.accepted.connect(dialog.accept)
            layout.addWidget(buttons)

            dialog.exec()

        except Exception as error:
            logger.exception("Unable to display details for scan %s.", scan_id)
            QMessageBox.critical(
                self,
                "Scan Details Error",
                f"Could not load scan details:\n{error}",
            )

    @staticmethod
    def _escape(value):
        if value is None or value == "":
            return "N/A"
        text = str(value)
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )
