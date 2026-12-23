
import re
import uuid
import csv
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape


from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)

from config import Config


class ReportGenerator:
    """
    Generates PDF vulnerability assessment reports for VulnScope.
    """

    def __init__(self):
        self.output_dir = Path(Config.PDF_REPORTS_DIR)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.csv_output_dir = Path(Config.CSV_REPORTS_DIR)
        self.csv_output_dir.mkdir(parents=True, exist_ok=True)

        self.styles = getSampleStyleSheet()

        self.styles.add(
            ParagraphStyle(
                name="ReportTitle",
                parent=self.styles["Title"],
                fontSize=22,
                leading=28,
                alignment=TA_CENTER,
                textColor=colors.HexColor("#6C3FC5"),
                spaceAfter=12
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="SectionHeading",
                parent=self.styles["Heading2"],
                fontSize=13,
                leading=17,
                textColor=colors.HexColor("#6C3FC5"),
                spaceBefore=12,
                spaceAfter=8
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="SmallText",
                parent=self.styles["BodyText"],
                fontSize=8,
                leading=11
            )
        )

    @staticmethod
    def safe_text(value):
        if value is None or value == "":
            return "N/A"

        return escape(str(value))

    @staticmethod
    def safe_filename(value):
        if not isinstance(value, str):
            value = "vulnscope_report"

        value = re.sub(r"[^a-zA-Z0-9_-]+", "_", value)
        return value.strip("_")[:60] or "vulnscope_report"

    def create_filename(self, prefix="vulnscope_report"):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        unique_id = uuid.uuid4().hex[:8]

        safe_prefix = self.safe_filename(prefix)

        return f"{safe_prefix}_{timestamp}_{unique_id}.pdf"

    def create_summary_table(self, scan_data, vulnerabilities):
        severity_counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "unknown": 0
        }

        for vulnerability in vulnerabilities:
            severity = str(
                vulnerability.get("severity", "unknown")
            ).lower()

            if severity in severity_counts:
                severity_counts[severity] += 1
            else:
                severity_counts["unknown"] += 1

        summary = [
            ["Scan Summary", "Value"],
            ["Target", self.safe_text(scan_data.get("target"))],
            ["Hostname", self.safe_text(scan_data.get("hostname"))],
            ["Scan Status", self.safe_text(scan_data.get("status"))],
            ["Scan Type", self.safe_text(scan_data.get("scan_type"))],
            ["Port Range", self.safe_text(scan_data.get("port_range"))],
            ["Scan Duration", self.safe_text(scan_data.get("scan_duration"))],
            ["Open Ports", str(len(scan_data.get("services", scan_data.get("open_ports", []))))],
            ["Total Vulnerability Findings", str(len(vulnerabilities))],
        ]

        for severity, count in severity_counts.items():
            summary.append([
                severity.capitalize(),
                str(count)
            ])

        return summary

    def create_services_table(self, services):
        data = [[
            "Port",
            "Protocol",
            "Service",
            "Product",
            "Version"
        ]]

        for service in services:
            data.append([
                self.safe_text(service.get("port")),
                self.safe_text(service.get("protocol")),
                self.safe_text(service.get("service")),
                self.safe_text(service.get("product")),
                self.safe_text(
                    service.get("original_version")
                    or service.get("version")
                )
            ])

        return data

    def create_vulnerability_table(self, vulnerabilities):
        data = [[
            "CVE ID",
            "Product",
            "Version",
            "CVSS",
            "Severity",
            "Match Status"
        ]]

        for vulnerability in vulnerabilities:
            data.append([
                self.safe_text(vulnerability.get("cve_id")),
                self.safe_text(vulnerability.get("product")),
                self.safe_text(vulnerability.get("version")),
                self.safe_text(vulnerability.get("risk_score")),
                self.safe_text(vulnerability.get("severity")),
                self.safe_text(
                    vulnerability.get("match_status")
                    or vulnerability.get("assessment_status")
                )
            ])

        return data

    def create_table(self, data, column_widths=None):
        table = Table(
            data,
            colWidths=column_widths,
            repeatRows=1,
            hAlign="LEFT"
        )

        table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#30204F")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCCCCC")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                    colors.white,
                    colors.HexColor("#F3F0F8")
                ]),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
            ])
        )

        return table

    def generate_pdf(self, scan_data, vulnerabilities=None, filename=None):
        """
        Generate a PDF report.

        scan_data:
            Dictionary containing target, hostname, status,
            scan_type, port_range, scan_duration, services
            or open_ports.

        vulnerabilities:
            List of vulnerability assessment dictionaries.

        Returns:
            Dictionary containing success, filename and filepath.
        """

        if not isinstance(scan_data, dict):
            raise ValueError("Scan data must be a dictionary.")

        if vulnerabilities is None:
            vulnerabilities = []

        if not isinstance(vulnerabilities, list):
            raise ValueError("Vulnerabilities must be a list.")

        if not all(isinstance(item, dict) for item in vulnerabilities):
            raise ValueError(
                "Every vulnerability must be a dictionary."
            )

        services = scan_data.get(
            "services",
            scan_data.get("open_ports", [])
        )

        if not isinstance(services, list):
            raise ValueError("Services must be provided as a list.")

        if not all(isinstance(item, dict) for item in services):
            raise ValueError("Every service must be a dictionary.")

        if filename is None:
            filename = self.create_filename()

        filename = Path(filename).name

        if not filename.lower().endswith(".pdf"):
            filename += ".pdf"

        filename = self.safe_filename(
            Path(filename).stem
        ) + ".pdf"

        filepath = self.output_dir / filename

        document = SimpleDocTemplate(
            str(filepath),
            pagesize=A4,
            rightMargin=15 * mm,
            leftMargin=15 * mm,
            topMargin=15 * mm,
            bottomMargin=15 * mm
        )

        story = []

        generated_at = datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

        story.append(
            Paragraph(
                "VulnScope",
                self.styles["ReportTitle"]
            )
        )

        story.append(
            Paragraph(
                "Network Vulnerability Assessment Report",
                self.styles["Heading2"]
            )
        )

        story.append(Spacer(1, 8))

        story.append(
            Paragraph(
                f"<b>Generated:</b> {generated_at}",
                self.styles["BodyText"]
            )
        )

        story.append(Spacer(1, 12))

        story.append(
            Paragraph(
                "1. Executive Summary",
                self.styles["SectionHeading"]
            )
        )

        summary_data = self.create_summary_table(
            scan_data,
            vulnerabilities
        )

        story.append(
            self.create_table(
                summary_data,
                [65 * mm, 105 * mm]
            )
        )

        story.append(
            Paragraph(
                "2. Discovered Services",
                self.styles["SectionHeading"]
            )
        )

        if services:
            story.append(
                self.create_table(
                    self.create_services_table(services),
                    [18 * mm, 20 * mm, 35 * mm, 48 * mm, 49 * mm]
                )
            )
        else:
            story.append(
                Paragraph(
                    "No open services were recorded.",
                    self.styles["BodyText"]
                )
            )

        story.append(
            Paragraph(
                "3. Vulnerability Findings",
                self.styles["SectionHeading"]
            )
        )

        if vulnerabilities:
            story.append(
                self.create_table(
                    self.create_vulnerability_table(vulnerabilities),
                    [31 * mm, 37 * mm, 28 * mm, 17 * mm, 25 * mm, 32 * mm]
                )
            )
        else:
            story.append(
                Paragraph(
                    "No vulnerability findings were provided.",
                    self.styles["BodyText"]
                )
            )

        story.append(Spacer(1, 15))

        story.append(
            Paragraph(
                "4. Assessment Limitations",
                self.styles["SectionHeading"]
            )
        )

        limitation_text = (
            "This report is based on the scan results and vulnerability "
            "records supplied to VulnScope. Service identification and "
            "version-based CVE matching can produce false positives or "
            "miss vulnerabilities. A CVE match does not prove exploitability. "
            "Findings should be validated against vendor advisories, "
            "installed package revisions, configurations and the "
            "affected system."
        )

        story.append(
            Paragraph(
                limitation_text,
                self.styles["SmallText"]
            )
        )

        document.build(story)

        return {
            "success": True,
            "filename": filename,
            "filepath": str(filepath),
            "message": "PDF report generated successfully."
        }

    
    def generate_csv(self, scan_data, vulnerabilities=None, filename=None):
        """Generate a CSV vulnerability assessment report."""

        if not isinstance(scan_data, dict):
            raise ValueError("Scan data must be a dictionary.")

        if vulnerabilities is None:
            vulnerabilities = []

        if not isinstance(vulnerabilities, list):
            raise ValueError("Vulnerabilities must be a list.")

        if not all(isinstance(item, dict) for item in vulnerabilities):
            raise ValueError("Every vulnerability must be a dictionary.")

        services = scan_data.get(
            "services",
            scan_data.get("open_ports", [])
        )

        if not isinstance(services, list):
            raise ValueError("Services must be a list.")

        if not all(isinstance(item, dict) for item in services):
            raise ValueError("Every service must be a dictionary.")

        if filename is None:
            filename = self.create_filename().replace(".pdf", ".csv")

        filename = Path(filename).name

        if not filename.lower().endswith(".csv"):
            filename += ".csv"

        filename = self.safe_filename(
            Path(filename).stem
        ) + ".csv"

        filepath = self.csv_output_dir / filename

        with filepath.open(
            mode="w",
            newline="",
            encoding="utf-8-sig"
        ) as csv_file:

            writer = csv.writer(csv_file)

            writer.writerow(["VULNSCOPE NETWORK ASSESSMENT REPORT"])
            writer.writerow(["Generated At", datetime.now(timezone.utc).isoformat()])
            writer.writerow(["Target", scan_data.get("target", "N/A")])
            writer.writerow(["Hostname", scan_data.get("hostname", "N/A")])
            writer.writerow(["Status", scan_data.get("status", "N/A")])
            writer.writerow(["Scan Type", scan_data.get("scan_type", "N/A")])
            writer.writerow(["Port Range", scan_data.get("port_range", "N/A")])
            writer.writerow(["Duration", scan_data.get("scan_duration", "N/A")])

            writer.writerow([])

            writer.writerow(["DISCOVERED SERVICES"])
            writer.writerow([
                "Port", "Protocol", "Service",
                "Product", "Version", "State"
            ])

            for service in services:
                writer.writerow([
                    service.get("port", "N/A"),
                    service.get("protocol", "N/A"),
                    service.get("service", "N/A"),
                    service.get("product", "N/A"),
                    service.get("original_version")
                    or service.get("version", "N/A"),
                    service.get("state", "N/A")
                ])

            writer.writerow([])

            writer.writerow(["VULNERABILITY FINDINGS"])
            writer.writerow([
                "CVE ID", "Product", "Version",
                "Description", "CVSS Score",
                "Severity", "Match Status"
            ])

            for vulnerability in vulnerabilities:
                writer.writerow([
                    vulnerability.get("cve_id", "N/A"),
                    vulnerability.get("product", "N/A"),
                    vulnerability.get("version", "N/A"),
                    vulnerability.get("description", "N/A"),
                    vulnerability.get("risk_score", "N/A"),
                    vulnerability.get("severity", "unknown"),
                    vulnerability.get("match_status", "N/A")
                ])

        return {
            "success": True,
            "filename": filename,
            "filepath": str(filepath),
            "message": "CSV report generated successfully."
        }

