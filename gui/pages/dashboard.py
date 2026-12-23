
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QFrame,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QProgressBar,
)
from PySide6.QtCore import Qt

from core.database.db_manager import DatabaseManager


class DashboardPage(QWidget):

    def __init__(self):
        super().__init__()

        self.db = DatabaseManager()

        self.setup_ui()
        self.load_dashboard_data()

    # ==================================================
    # UI SETUP
    # ==================================================

    def setup_ui(self):

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 15, 0, 20)
        main_layout.setSpacing(20)

        # Header
        header = QHBoxLayout()

        heading_layout = QVBoxLayout()

        title = QLabel("Security Overview")
        title.setObjectName("section_title")

        description = QLabel(
            "Monitor network scans, discovered hosts "
            "and vulnerability assessment results."
        )
        description.setObjectName("description")
        description.setWordWrap(True)

        heading_layout.addWidget(title)
        heading_layout.addWidget(description)

        self.refresh_button = QPushButton("Refresh Dashboard")
        self.refresh_button.setObjectName("refresh_button")
        self.refresh_button.clicked.connect(
            self.load_dashboard_data
        )

        header.addLayout(heading_layout)
        header.addStretch()
        header.addWidget(self.refresh_button)

        main_layout.addLayout(header)

        # KPI cards
        self.stats_layout = QGridLayout()
        self.stats_layout.setSpacing(15)

        self.total_scans_card = self.create_stat_card(
            "Total Scans", "0"
        )

        self.total_hosts_card = self.create_stat_card(
            "Hosts Discovered", "0"
        )

        self.affected_card = self.create_stat_card(
            "Affected Findings", "0"
        )

        self.potential_card = self.create_stat_card(
            "Potential Findings", "0"
        )

        cards = [
            self.total_scans_card,
            self.total_hosts_card,
            self.affected_card,
            self.potential_card,
        ]

        for index, card in enumerate(cards):
            self.stats_layout.addWidget(
                card, index // 2, index % 2
            )

        main_layout.addLayout(self.stats_layout)

        # Severity section
        severity_card = QFrame()
        severity_card.setObjectName("dashboard_card")

        severity_layout = QVBoxLayout(severity_card)
        severity_layout.setContentsMargins(20, 20, 20, 20)
        severity_layout.setSpacing(14)

        severity_title = QLabel(
            "Vulnerability Severity Distribution"
        )
        severity_title.setObjectName("card_title")

        severity_layout.addWidget(severity_title)

        self.severity_bars = {}

        for severity in [
            "Critical",
            "High",
            "Medium",
            "Low",
            "Informational",
            "Unknown",
        ]:
            row = QHBoxLayout()

            label = QLabel(severity)
            label.setObjectName("severity_label")
            label.setFixedWidth(105)

            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setFixedHeight(12)

            count = QLabel("0")
            count.setObjectName("severity_count")
            count.setFixedWidth(35)
            count.setAlignment(
                Qt.AlignmentFlag.AlignRight
            )

            row.addWidget(label)
            row.addWidget(bar, 1)
            row.addWidget(count)

            severity_layout.addLayout(row)

            self.severity_bars[severity.lower()] = (
                bar, count
            )

        main_layout.addWidget(severity_card)

        # Recent scans
        scans_card = QFrame()
        scans_card.setObjectName("dashboard_card")

        scans_layout = QVBoxLayout(scans_card)
        scans_layout.setContentsMargins(20, 20, 20, 20)
        scans_layout.setSpacing(12)

        scans_title = QLabel("Recent Scans")
        scans_title.setObjectName("card_title")

        scans_layout.addWidget(scans_title)

        self.scans_table = QTableWidget()
        self.scans_table.setColumnCount(5)

        self.scans_table.setHorizontalHeaderLabels([
            "Scan ID",
            "Target",
            "Scan Type",
            "Status",
            "Date",
        ])

        self.configure_table(self.scans_table)
        scans_layout.addWidget(self.scans_table)

        main_layout.addWidget(scans_card)

        # Recent findings
        findings_card = QFrame()
        findings_card.setObjectName("dashboard_card")

        findings_layout = QVBoxLayout(findings_card)
        findings_layout.setContentsMargins(20, 20, 20, 20)
        findings_layout.setSpacing(12)

        findings_title = QLabel("Recent Vulnerability Findings")
        findings_title.setObjectName("card_title")

        findings_layout.addWidget(findings_title)

        self.findings_table = QTableWidget()
        self.findings_table.setColumnCount(6)

        self.findings_table.setHorizontalHeaderLabels([
            "CVE ID",
            "Product",
            "Port",
            "Match Status",
            "Severity",
            "CVSS",
        ])

        self.configure_table(self.findings_table)
        findings_layout.addWidget(self.findings_table)

        main_layout.addWidget(findings_card)

        self.status_label = QLabel(
            "Dashboard ready."
        )
        self.status_label.setObjectName("description")

        main_layout.addWidget(self.status_label)

        self.apply_styles()

    # ==================================================
    # STAT CARDS
    # ==================================================

    def create_stat_card(self, title, value):

        card = QFrame()
        card.setObjectName("stat_card")

        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(8)

        value_label = QLabel(value)
        value_label.setObjectName("stat_value")

        title_label = QLabel(title)
        title_label.setObjectName("stat_title")

        layout.addWidget(value_label)
        layout.addWidget(title_label)

        card.value_label = value_label

        return card

    # ==================================================
    # TABLE CONFIGURATION
    # ==================================================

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

        table.horizontalHeader().setSectionResizeMode(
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

    # ==================================================
    # LOAD DASHBOARD DATA
    # ==================================================

    def load_dashboard_data(self):

        self.refresh_button.setEnabled(False)
        self.status_label.setText(
            "Loading dashboard information..."
        )

        try:
            stats = self.get_dashboard_stats()

            self.update_stat_cards(stats)
            self.update_severity_chart(stats["severity"])

            self.load_recent_scans()
            self.load_recent_findings()

            self.status_label.setText(
                "Dashboard updated successfully."
            )

        except Exception as error:

            self.status_label.setText(
                f"Dashboard loading failed: {error}"
            )

        finally:
            self.refresh_button.setEnabled(True)

    # ==================================================
    # DATABASE STATISTICS
    # ==================================================

    def get_dashboard_stats(self):

        scans = self.db.fetch_one("""
            SELECT COUNT(*) AS total
            FROM scans
        """)

        hosts = self.db.fetch_one("""
            SELECT COUNT(*) AS total
            FROM hosts
        """)

        affected = self.db.fetch_one("""
            SELECT COUNT(*) AS total
            FROM scan_vulnerabilities
            WHERE match_status = 'affected'
        """)

        potential = self.db.fetch_one("""
            SELECT COUNT(*) AS total
            FROM scan_vulnerabilities
            WHERE match_status = 'potential'
        """)

        severity_rows = self.db.fetch_all("""
            SELECT
                LOWER(COALESCE(severity, 'unknown')) AS severity,
                COUNT(*) AS total
            FROM scan_vulnerabilities
            GROUP BY LOWER(COALESCE(severity, 'unknown'))
        """)

        severity = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "unknown": 0,
        }

        for row in severity_rows:

            key = row["severity"]

            if key in severity:
                severity[key] = row["total"]

            else:
                severity["unknown"] += row["total"]

        return {
            "total_scans": scans["total"],
            "total_hosts": hosts["total"],
            "affected": affected["total"],
            "potential": potential["total"],
            "severity": severity,
        }

    # ==================================================
    # UPDATE STAT CARDS
    # ==================================================

    def update_stat_cards(self, stats):

        self.total_scans_card.value_label.setText(
            str(stats["total_scans"])
        )

        self.total_hosts_card.value_label.setText(
            str(stats["total_hosts"])
        )

        self.affected_card.value_label.setText(
            str(stats["affected"])
        )

        self.potential_card.value_label.setText(
            str(stats["potential"])
        )

    # ==================================================
    # UPDATE SEVERITY DISTRIBUTION
    # ==================================================

    def update_severity_chart(self, severity):

        maximum = max(severity.values(), default=0)

        for name, (bar, count) in self.severity_bars.items():

            value = severity.get(name, 0)

            percentage = (
                round((value / maximum) * 100)
                if maximum > 0
                else 0
            )

            bar.setValue(percentage)
            count.setText(str(value))

    # ==================================================
    # RECENT SCANS
    # ==================================================

    def load_recent_scans(self):

        rows = self.db.fetch_all("""
            SELECT
                id,
                target,
                scan_type,
                status,
                created_at
            FROM scans
            ORDER BY id DESC
            LIMIT 7
        """)

        self.scans_table.setRowCount(len(rows))

        for index, row in enumerate(rows):

            values = [
                row["id"],
                row["target"],
                row["scan_type"],
                row["status"],
                row["created_at"],
            ]

            self.set_table_row(
                self.scans_table,
                index,
                values
            )

    # ==================================================
    # RECENT VULNERABILITY FINDINGS
    # ==================================================

    def load_recent_findings(self):

        rows = self.db.fetch_all("""
            SELECT
                sv.detected_at,
                sv.match_status,
                sv.severity,
                v.cve_id,
                v.cvss_score,
                s.product,
                s.port
            FROM scan_vulnerabilities sv
            JOIN vulnerabilities v
                ON sv.vulnerability_id = v.id
            JOIN services s
                ON sv.service_id = s.id
            ORDER BY sv.id DESC
            LIMIT 10
        """)

        self.findings_table.setRowCount(len(rows))

        for index, row in enumerate(rows):

            values = [
                row["cve_id"],
                row["product"],
                row["port"],
                row["match_status"],
                row["severity"],
                row["cvss_score"],
            ]

            self.set_table_row(
                self.findings_table,
                index,
                values
            )

    # ==================================================
    # STYLES
    # ==================================================

    def apply_styles(self):

        self.setStyleSheet("""

            #section_title {
                color: #FFFFFF;
                font-size: 21px;
                font-weight: bold;
            }

            #description {
                color: #8191A8;
                font-size: 12px;
            }

            #dashboard_card, #stat_card {
                background-color: #101B2D;
                border: 1px solid #1D2A3D;
                border-radius: 10px;
            }

            #stat_value {
                color: #39D98A;
                font-size: 27px;
                font-weight: bold;
            }

            #stat_title {
                color: #9AAAC0;
                font-size: 12px;
            }

            #card_title {
                color: #FFFFFF;
                font-size: 15px;
                font-weight: bold;
            }

            #severity_label {
                color: #C4D0E0;
                font-size: 12px;
            }

            #severity_count {
                color: #39D98A;
                font-weight: bold;
            }

            QProgressBar {
                background-color: #09111E;
                border: none;
                border-radius: 5px;
            }

            QProgressBar::chunk {
                background-color: #39D98A;
                border-radius: 5px;
            }

            #refresh_button {
                background-color: #19A86B;
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 10px 16px;
                font-weight: bold;
            }

            #refresh_button:hover {
                background-color: #22C77D;
            }

            #refresh_button:disabled {
                background-color: #26364B;
                color: #8191A8;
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
                padding: 9px;
                border: none;
                font-weight: bold;
            }

        """)
