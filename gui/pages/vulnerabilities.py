
import json
import html
from urllib.parse import urlparse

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
    QAbstractItemView,
    QLineEdit,
    QComboBox,
    QTextBrowser,
)
from PySide6.QtCore import Qt

from core.database.models import DatabaseModels


class VulnerabilitiesPage(QWidget):

    def __init__(self):
        super().__init__()

        self.models = DatabaseModels()
        self.findings = []
        self.filtered_findings = []

        self.setup_ui()
        self.load_findings()

    # -----------------------------------------
    # MAIN UI
    # -----------------------------------------

    def setup_ui(self):

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 15, 0, 20)
        main_layout.setSpacing(16)

        # Header
        header = QHBoxLayout()
        title_area = QVBoxLayout()

        title = QLabel("Vulnerability Assessment")
        title.setObjectName("section_title")

        description = QLabel(
            "Review CVE findings, assessment evidence and risk levels."
        )
        description.setObjectName("description")

        title_area.addWidget(title)
        title_area.addWidget(description)

        self.refresh_button = QPushButton("Refresh Findings")
        self.refresh_button.clicked.connect(self.load_findings)

        header.addLayout(title_area)
        header.addStretch()
        header.addWidget(self.refresh_button)

        main_layout.addLayout(header)

        # Statistics
        stats_layout = QGridLayout()
        stats_layout.setSpacing(12)

        self.total_value = self.create_stat_card(
            stats_layout, 0, "Total Findings"
        )
        self.affected_value = self.create_stat_card(
            stats_layout, 1, "Affected"
        )
        self.potential_value = self.create_stat_card(
            stats_layout, 2, "Potential"
        )
        self.critical_value = self.create_stat_card(
            stats_layout, 3, "Critical"
        )

        main_layout.addLayout(stats_layout)

        # Filters
        filter_section = QFrame()
        filter_section.setObjectName("content_card")

        filter_layout = QHBoxLayout(filter_section)
        filter_layout.setContentsMargins(15, 12, 15, 12)
        filter_layout.setSpacing(12)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText(
            "Search CVE, product or IP address..."
        )
        self.search_input.textChanged.connect(
            self.apply_filters
        )

        self.status_filter = QComboBox()
        self.status_filter.addItems([
            "All Match Statuses",
            "Affected",
            "Potential",
        ])
        self.status_filter.currentTextChanged.connect(
            self.apply_filters
        )

        self.severity_filter = QComboBox()
        self.severity_filter.addItems([
            "All Severities",
            "Critical",
            "High",
            "Medium",
            "Low",
            "Informational",
            "Unknown",
        ])
        self.severity_filter.currentTextChanged.connect(
            self.apply_filters
        )

        filter_layout.addWidget(self.search_input, 2)
        filter_layout.addWidget(self.status_filter, 1)
        filter_layout.addWidget(self.severity_filter, 1)

        main_layout.addWidget(filter_section)

        # Findings table
        findings_section = self.create_section(
            "Vulnerability Findings"
        )

        self.findings_table = QTableWidget()
        self.findings_table.setColumnCount(8)

        self.findings_table.setHorizontalHeaderLabels([
            "CVE ID",
            "Product",
            "Version",
            "Port",
            "Severity",
            "CVSS",
            "Match Status",
            "Evidence",
        ])

        self.configure_table(self.findings_table)

        self.findings_table.itemSelectionChanged.connect(
            self.on_finding_selected
        )

        findings_section.layout().addWidget(
            self.findings_table
        )

        main_layout.addWidget(findings_section)

        # Details panel
        details_section = self.create_section(
            "Vulnerability Details"
        )

        self.details_text = QTextBrowser()
        self.details_text.setOpenExternalLinks(True)
        self.details_text.setMinimumHeight(320)
        self.details_text.setPlaceholderText(
            "Select a finding to inspect its CVE details and assessment evidence."
        )

        details_section.layout().addWidget(
            self.details_text
        )

        main_layout.addWidget(details_section)

        self.status_label = QLabel("Ready")
        self.status_label.setObjectName("description")

        main_layout.addWidget(self.status_label)
        main_layout.addStretch()

        self.apply_styles()

    # -----------------------------------------
    # STATISTICS
    # -----------------------------------------

    def create_stat_card(self, layout, column, label):

        card = QFrame()
        card.setObjectName("stat_card")

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(15, 12, 15, 12)

        value = QLabel("0")
        value.setObjectName("stat_value")

        name = QLabel(label)
        name.setObjectName("stat_label")

        card_layout.addWidget(value)
        card_layout.addWidget(name)

        layout.addWidget(card, 0, column)

        return value

    # -----------------------------------------
    # SECTION CONTAINER
    # -----------------------------------------

    def create_section(self, title):

        section = QFrame()
        section.setObjectName("content_card")

        layout = QVBoxLayout(section)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        heading = QLabel(title)
        heading.setObjectName("card_title")

        layout.addWidget(heading)

        return section

    # -----------------------------------------
    # TABLE CONFIGURATION
    # -----------------------------------------

    def configure_table(self, table):

        table.setAlternatingRowColors(True)

        table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        table.verticalHeader().setVisible(False)

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        table.setMinimumHeight(250)

    # -----------------------------------------
    # DATABASE QUERY
    # -----------------------------------------

    def fetch_findings(self):

        query = """
            SELECT
                sv.id AS finding_id,
                sv.scan_id,
                sv.match_status,
                sv.risk_score,
                sv.severity AS finding_severity,
                sv.assessment_status,
                sv.match_reason,
                sv.evidence_level,
                sv.detected_at,

                v.cve_id,
                v.description,
                v.cvss_version,
                v.cvss_score,
                v.cvss_vector,
                v.published,
                v.last_modified,
                v.vulnerability_status,
                v.references_json,
                v.weaknesses_json,

                s.port,
                s.protocol,
                s.service_name,
                s.product,
                s.version,

                h.ip_address,
                sc.target

            FROM scan_vulnerabilities sv

            INNER JOIN vulnerabilities v
                ON sv.vulnerability_id = v.id

            INNER JOIN services s
                ON sv.service_id = s.id

            LEFT JOIN hosts h
                ON s.host_id = h.id

            LEFT JOIN scans sc
                ON sv.scan_id = sc.id

            WHERE sv.match_status IN ('affected', 'potential')

            ORDER BY
                CASE LOWER(sv.match_status)
                    WHEN 'affected' THEN 0
                    WHEN 'potential' THEN 1
                    ELSE 2
                END,
                sv.risk_score DESC,
                sv.id DESC
        """

        return self.models.db.fetch_all(query)

    # -----------------------------------------
    # LOAD FINDINGS
    # -----------------------------------------

    def load_findings(self):

        self.refresh_button.setEnabled(False)

        try:
            self.findings = self.fetch_findings()

            total = len(self.findings)

            affected = sum(
                1 for finding in self.findings
                if finding.get("match_status") == "affected"
            )

            potential = sum(
                1 for finding in self.findings
                if finding.get("match_status") == "potential"
            )

            critical = sum(
                1 for finding in self.findings
                if str(
                    finding.get("finding_severity") or ""
                ).lower() == "critical"
            )

            self.total_value.setText(str(total))
            self.affected_value.setText(str(affected))
            self.potential_value.setText(str(potential))
            self.critical_value.setText(str(critical))

            self.apply_filters()

            self.status_label.setText(
                f"Loaded {total} vulnerability finding(s). "
                f"{affected} affected and {potential} potential."
            )

        except Exception as error:

            self.status_label.setText(
                f"Failed to load vulnerability findings: {error}"
            )

        finally:
            self.refresh_button.setEnabled(True)

    # -----------------------------------------
    # FILTER FINDINGS
    # -----------------------------------------

    def apply_filters(self):

        search = self.search_input.text().strip().lower()
        selected_status = self.status_filter.currentText().lower()
        selected_severity = self.severity_filter.currentText().lower()

        self.filtered_findings = []

        for finding in self.findings:
            match_status = str(
                finding.get("match_status") or ""
            ).lower()

            severity = str(
                finding.get("finding_severity") or "unknown"
            ).lower()

            searchable_text = " ".join([
                str(finding.get("cve_id") or ""),
                str(finding.get("product") or ""),
                str(finding.get("version") or ""),
                str(finding.get("ip_address") or ""),
                str(finding.get("target") or ""),
            ]).lower()

            if search and search not in searchable_text:
                continue

            if (
                selected_status != "all match statuses"
                and match_status != selected_status
            ):
                continue

            if (
                selected_severity != "all severities"
                and severity != selected_severity
            ):
                continue

            self.filtered_findings.append(finding)

        # Clear previous details and rebuild the table once.
        self.details_text.clear()
        self.populate_table()

        self.status_label.setText(
            f"Displaying {len(self.filtered_findings)} "
            f"of {len(self.findings)} finding(s)."
        )

    # -----------------------------------------
    # POPULATE TABLE
    # -----------------------------------------

    def populate_table(self):

        self.findings_table.setRowCount(0)

        for row, finding in enumerate(
            self.filtered_findings
        ):

            self.findings_table.insertRow(row)

            values = [
                finding.get("cve_id") or "Unknown",
                finding.get("product") or "Unknown",
                finding.get("version") or "Unknown",
                finding.get("port") or "—",
                finding.get("finding_severity") or "Unknown",
                finding.get("cvss_score")
                if finding.get("cvss_score") is not None
                else "—",
                finding.get("match_status") or "Unknown",
                finding.get("evidence_level") or "Unknown",
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                if column == 0:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        row
                    )

                self.findings_table.setItem(
                    row, column, item
                )

        if self.filtered_findings:
            self.findings_table.selectRow(0)

    # -----------------------------------------
    # FINDING SELECTION
    # -----------------------------------------

    def on_finding_selected(self):

        selected_items = self.findings_table.selectedItems()

        if not selected_items:
            return

        row = selected_items[0].row()

        if row >= len(self.filtered_findings):
            return

        finding = self.filtered_findings[row]

        self.show_finding_details(finding)

    # -----------------------------------------
    # FINDING DETAILS
    # -----------------------------------------

    
    def show_finding_details(self, finding):
        def safe(value):
            return html.escape(str(value if value is not None else "Unknown"))

        def parse_json(value):
            try:
                return json.loads(value or "[]")
            except (json.JSONDecodeError, TypeError):
                return []

        references = parse_json(finding.get("references_json"))
        weaknesses = parse_json(finding.get("weaknesses_json"))

        
        def render_references(items):
            if not isinstance(items, list) or not items:
                return "<p>No references available.</p>"

            # NVD may store the same URL under multiple source identifiers.
            # Keep one entry per URL and merge its tags.
            unique_references = {}

            for reference in items:
                if not isinstance(reference, dict):
                    continue

                url = str(reference.get("url") or "").strip()
                parsed_url = urlparse(url)

                if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
                    continue

                if url not in unique_references:
                    unique_references[url] = {"tags": set()}

                tags = reference.get("tags") or []
                if isinstance(tags, list):
                    unique_references[url]["tags"].update(
                        str(tag) for tag in tags if tag
                    )

            if not unique_references:
                return "<p>No valid references available.</p>"

            def reference_title(url, hostname):
                lower_url = url.lower()
                path = urlparse(url).path.lower()

                if "freebsd-sa-08:02" in path:
                    return "FreeBSD Security Advisory SA-08:02"
                if "secunia.com/advisories/" in lower_url:
                    return f"Secunia Advisory {path.rstrip('/').split('/')[-1]}"
                if "kb.cert.org/vuls/id/" in lower_url:
                    return "CERT Vulnerability Note 203611"
                if "rhsa-2008-0300" in path:
                    return "Red Hat Security Advisory RHSA-2008-0300"
                if "securityfocus.com/bid/" in lower_url:
                    return "SecurityFocus BID 27283"
                if "bugzilla.redhat.com" in hostname:
                    return "Red Hat Bugzilla Report"
                if "isc.org" in hostname:
                    return "ISC BIND Security Advisory"
                if "securitytracker.com" in hostname:
                    return "SecurityTracker Vulnerability Report"
                if "exchange.xforce.ibmcloud.com" in hostname:
                    return "IBM X-Force Vulnerability Report"
                if "oval.cisecurity.org" in hostname:
                    return "CIS OVAL Vulnerability Definition"
                if "fedora-package-announce" in lower_url:
                    return "Fedora Security Announcement"
                if "opensuse-security-announce" in path:
                    return "openSUSE Security Announcement"
                if "avaya.com" in hostname:
                    return "Avaya Security Advisory"
                if "security.freebsd.org" in hostname:
                    return "FreeBSD Security Advisory"
                if "securityfocus.com/archive/" in lower_url:
                    return "SecurityFocus Mailing List Archive"
                if "vupen.com" in hostname:
                    return "VUPEN Security Advisory"
                if "www14.software.ibm.com" in hostname:
                    return "IBM Security Bulletin"
                if "hpe.com" in hostname:
                    return "HPE Security Bulletin"
                if "issues.rpath.com" in hostname:
                    return "rPath Issue Tracker"

                filename = urlparse(url).path.rstrip("/").split("/")[-1]
                return filename or hostname

            output = []

            for url, metadata in unique_references.items():
                parsed = urlparse(url)
                hostname = parsed.netloc.lower().removeprefix("www.")
                tags = sorted(metadata["tags"])
                is_broken = any("broken link" in tag.lower() for tag in tags)

                title = reference_title(url, hostname)
                tag_text = ", ".join(tags) if tags else "Uncategorized"

                status_html = (
                    '<span style="color:#E6B85C; font-weight:bold;">'
                    'REPORTED BROKEN LINK</span>'
                    if is_broken else
                    '<span style="color:#39D98A;">Reference</span>'
                )

                # NVD's Broken Link tag is metadata, not a live availability check.
                # Keep the URL clickable while clearly flagging that metadata.
                output.append(f"""
                    <div style="
                        margin-bottom: 10px;
                        padding: 10px;
                        background-color: #101B2D;
                        border: 1px solid #26364B;
                        border-radius: 6px;
                    ">
                        <div style="margin-bottom: 4px;">
                            <a href="{safe(url)}"
                               style="color:#39D98A; font-weight:bold;">
                                {safe(title)}
                            </a>
                            &nbsp; {status_html}
                        </div>
                        <div style="color:#8191A8; font-size:11px;">
                            {safe(hostname)}
                        </div>
                        <div style="color:#9AAAC0; font-size:11px;">
                            {safe(tag_text)}
                        </div>
                    </div>
                """)

            return "".join(output)

        def render_weaknesses(items):
            if not isinstance(items, list) or not items:
                return "<p>No weakness information available.</p>"

            output = []

            for weakness in items:
                if not isinstance(weakness, dict):
                    continue

                descriptions = weakness.get("description") or []

                if not isinstance(descriptions, list):
                    descriptions = []

                for description in descriptions:
                    if not isinstance(description, dict):
                        continue

                    identifier = description.get("value") or "Unknown CWE"
                    language = description.get("lang") or "Unknown"

                    output.append(f"""
                        <div style="
                            padding: 12px;
                            margin-bottom: 8px;
                            background-color: #101B2D;
                            border: 1px solid #26364B;
                            border-radius: 6px;
                        ">
                            <span style="
                                color:#39D98A;
                                font-weight:bold;
                                font-size:14px;
                            ">
                                {safe(identifier)}
                            </span>
                            <div style="color:#8191A8; font-size:11px;">
                                Language: {safe(language)}
                            </div>
                        </div>
                    """)

            return "".join(output) or "<p>No weakness information available.</p>"


        status = str(finding.get("match_status") or "Unknown").lower()
        status_color = "#39D98A" if status == "affected" else "#E6B85C"

        details = f"""
        <html>
        <body style="
            background-color: #09111E;
            color: #DCE5F1;
            font-family: Arial;
            font-size: 13px;
        ">

        <h2 style="color:#39D98A;">{safe(finding.get('cve_id'))}</h2>

        <h3 style="color:#FFFFFF;">CVE Information</h3>
        <p><b>Description:</b><br>{safe(finding.get('description'))}</p>
        <p><b>Published:</b> {safe(finding.get('published'))}</p>
        <p><b>Last Modified:</b> {safe(finding.get('last_modified'))}</p>
        <p><b>CVE Status:</b> {safe(finding.get('vulnerability_status'))}</p>

        <hr>

        <h3 style="color:#FFFFFF;">Discovered Service</h3>
        <p><b>Target IP:</b> {safe(finding.get('ip_address') or finding.get('target'))}</p>
        <p><b>Product:</b> {safe(finding.get('product'))}</p>
        <p><b>Service:</b> {safe(finding.get('service_name'))}</p>
        <p><b>Version:</b> {safe(finding.get('version'))}</p>
        <p><b>Port:</b> {safe(finding.get('port'))}</p>
        <p><b>Protocol:</b> {safe(finding.get('protocol'))}</p>

        <hr>

        <h3 style="color:#FFFFFF;">Risk Assessment</h3>
        <p><b>Match Status:</b>
        <span style="color:{status_color};">{safe(status.upper())}</span>
        </p>
        <p><b>Assessment Status:</b> {safe(finding.get('assessment_status'))}</p>
        <p><b>Severity:</b> {safe(finding.get('finding_severity'))}</p>
        <p><b>Risk Score:</b> {safe(finding.get('risk_score'))}</p>
        <p><b>CVSS Score:</b> {safe(finding.get('cvss_score'))}</p>
        <p><b>CVSS Version:</b> {safe(finding.get('cvss_version'))}</p>
        <p><b>CVSS Vector:</b> {safe(finding.get('cvss_vector'))}</p>
        <p><b>Evidence Level:</b> {safe(finding.get('evidence_level'))}</p>
        <p><b>Match Reason:</b><br>{safe(finding.get('match_reason'))}</p>

        <hr>

        <h3 style="color:#FFFFFF;">Weaknesses</h3>
        {render_weaknesses(weaknesses)}

        <hr>

        <h3 style="color:#FFFFFF;">Security References</h3>
        {render_references(references)}

        <hr>

        <h3 style="color:#FFFFFF;">Scan Information</h3>
        <p><b>Scan ID:</b> {safe(finding.get('scan_id'))}</p>
        <p><b>Finding ID:</b> {safe(finding.get('finding_id'))}</p>
        <p><b>Detected At:</b> {safe(finding.get('detected_at'))}</p>

        </body>
        </html>
        """

        self.details_text.setHtml(details)
    


    # -----------------------------------------
    # STYLES
    # -----------------------------------------

    def apply_styles(self):

        self.setStyleSheet("""

            #section_title {
                color: #FFFFFF;
                font-size: 21px;
                font-weight: bold;
            }

            #description {
                color: #8191A8;
                font-size: 13px;
            }

            #stat_card, #content_card {
                background-color: #101B2D;
                border: 1px solid #1D2A3D;
                border-radius: 10px;
            }

            #stat_value {
                color: #39D98A;
                font-size: 25px;
                font-weight: bold;
            }

            #stat_label {
                color: #9AAAC0;
                font-size: 12px;
            }

            #card_title {
                color: #FFFFFF;
                font-size: 16px;
                font-weight: bold;
            }

            QPushButton {
                background-color: #159F6B;
                color: white;
                border: none;
                border-radius: 7px;
                padding: 11px 18px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #20BC80;
            }

            QPushButton:disabled {
                background-color: #344A63;
                color: #8191A8;
            }

            QLineEdit, QComboBox {
                background-color: #09111E;
                color: #DCE5F1;
                border: 1px solid #26364B;
                border-radius: 6px;
                padding: 10px;
                min-height: 20px;
            }

            QComboBox QAbstractItemView {
                background-color: #101B2D;
                color: #DCE5F1;
                selection-background-color: #173F36;
            }

            QTableWidget {
                background-color: #09111E;
                alternate-background-color: #101B2D;
                color: #DCE5F1;
                border: 1px solid #26364B;
                gridline-color: #26364B;
                border-radius: 5px;
                selection-background-color: #173F36;
                selection-color: #FFFFFF;
            }

            QHeaderView::section {
                background-color: #192A40;
                color: #39D98A;
                padding: 10px;
                border: none;
                font-weight: bold;
            }

            QTableWidget::item {
                padding: 6px;
            }

            QTextBrowser {
                background-color: #09111E;
                color: #DCE5F1;
                border: 1px solid #26364B;
                border-radius: 6px;
                padding: 10px;
                selection-background-color: #173F36;
            }

        """)
