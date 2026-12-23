
import json
from datetime import datetime, timezone

from core.database.db_manager import DatabaseManager


class DatabaseModels:
    """
    Database operations for VulnScope.

    Uses DatabaseManager for SQLite access.
    """

    def __init__(self, db_manager=None):
        self.db = db_manager or DatabaseManager()

    @staticmethod
    def current_time():
        return datetime.now(timezone.utc).isoformat()

    # --------------------------------------------------
    # SCAN OPERATIONS
    # --------------------------------------------------

    def create_scan(
        self,
        target,
        scan_type="TCP Service and Version Detection",
        port_range="1-1000"
    ):
        if not isinstance(target, str) or not target.strip():
            raise ValueError("A valid scan target is required.")

        result = self.db.execute(
            """
            INSERT INTO scans (
                target, status, scan_type, port_range, started_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                target.strip(),
                "running",
                scan_type,
                port_range,
                self.current_time()
            )
        )

        return self.get_scan(result["lastrowid"])

    def update_scan(self, scan_id, **fields):
        allowed_fields = {
            "hostname",
            "status",
            "scan_duration",
            "completed_at",
            "error_message"
        }

        updates = {
            key: value
            for key, value in fields.items()
            if key in allowed_fields
        }

        if not updates:
            raise ValueError("No valid scan fields provided.")

        if "status" in updates:
            if updates["status"] not in {
                "pending", "running", "completed",
                "failed", "cancelled"
            }:
                raise ValueError("Invalid scan status.")

            if updates["status"] in {
                "completed", "failed", "cancelled"
            }:
                updates.setdefault(
                    "completed_at",
                    self.current_time()
                )

        columns = ", ".join(
            f"{column} = ?" for column in updates
        )

        values = list(updates.values())
        values.append(scan_id)

        result = self.db.execute(
            f"UPDATE scans SET {columns} WHERE id = ?",
            tuple(values)
        )

        if result["rowcount"] == 0:
            return None

        return self.get_scan(scan_id)

    def get_scan(self, scan_id):
        return self.db.fetch_one(
            "SELECT * FROM scans WHERE id = ?",
            (scan_id,)
        )

    def get_scan_history(
        self,
        target=None,
        status=None,
        limit=50,
        offset=0
    ):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("Limit must be a positive integer.")

        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("Offset must be a non-negative integer.")

        query = "SELECT * FROM scans WHERE 1=1"
        parameters = []

        if target:
            query += " AND target = ?"
            parameters.append(target)

        if status:
            query += " AND status = ?"
            parameters.append(status)

        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        parameters.extend([limit, offset])

        return self.db.fetch_all(query, tuple(parameters))

    # --------------------------------------------------
    # HOST OPERATIONS
    # --------------------------------------------------

    def get_or_create_host(
        self,
        ip_address,
        hostname=None,
        status="unknown"
    ):
        if not isinstance(ip_address, str) or not ip_address.strip():
            raise ValueError("A host IP address is required.")

        now = self.current_time()

        self.db.execute(
            """
            INSERT INTO hosts (
                ip_address, hostname, status, first_seen, last_seen
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ip_address) DO UPDATE SET
                hostname = COALESCE(excluded.hostname, hosts.hostname),
                status = excluded.status,
                last_seen = excluded.last_seen
            """,
            (ip_address.strip(), hostname, status, now, now)
        )

        return self.db.fetch_one(
            "SELECT * FROM hosts WHERE ip_address = ?",
            (ip_address.strip(),)
        )

    def link_host_to_scan(self, scan_id, host_id):
        self.db.execute(
            """
            INSERT OR IGNORE INTO scan_hosts (scan_id, host_id)
            VALUES (?, ?)
            """,
            (scan_id, host_id)
        )

    def get_hosts(self):
        return self.db.fetch_all(
            "SELECT * FROM hosts ORDER BY last_seen DESC"
        )

    def get_host(self, host_id):
        return self.db.fetch_one(
            "SELECT * FROM hosts WHERE id = ?",
            (host_id,)
        )

    # --------------------------------------------------
    # SERVICE OPERATIONS
    # --------------------------------------------------

    def add_service(self, scan_id, host_id, service):
        if not isinstance(service, dict):
            raise ValueError("Service must be a dictionary.")

        port = service.get("port")
        protocol = service.get("protocol", "tcp")

        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError("Service port must be an integer.")

        if not 1 <= port <= 65535:
            raise ValueError("Service port is out of range.")

        if protocol not in {"tcp", "udp"}:
            raise ValueError("Unsupported protocol.")

        result = self.db.execute(
            """
            INSERT INTO services (
                scan_id, host_id, port, protocol,
                service_name, product, vendor, version,
                original_version, state, extra_info, tunnel
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, host_id, port, protocol)
            DO UPDATE SET
                service_name = excluded.service_name,
                product = excluded.product,
                vendor = excluded.vendor,
                version = excluded.version,
                original_version = excluded.original_version,
                state = excluded.state,
                extra_info = excluded.extra_info,
                tunnel = excluded.tunnel
            """,
            (
                scan_id,
                host_id,
                port,
                protocol,
                service.get("service"),
                service.get("product"),
                service.get("vendor"),
                service.get("version"),
                service.get("original_version"),
                service.get("state"),
                service.get("extrainfo"),
                service.get("tunnel")
            )
        )

        return self.db.fetch_one(
            """
            SELECT * FROM services
            WHERE scan_id = ? AND host_id = ?
            AND port = ? AND protocol = ?
            """,
            (scan_id, host_id, port, protocol)
        )

    def get_services(self, host_id=None, scan_id=None):
        query = "SELECT * FROM services WHERE 1=1"
        parameters = []

        if host_id is not None:
            query += " AND host_id = ?"
            parameters.append(host_id)

        if scan_id is not None:
            query += " AND scan_id = ?"
            parameters.append(scan_id)

        query += " ORDER BY port"

        return self.db.fetch_all(query, tuple(parameters))

    # --------------------------------------------------
    # VULNERABILITY OPERATIONS
    # --------------------------------------------------

    def save_vulnerability(self, vulnerability):
        if not isinstance(vulnerability, dict):
            raise ValueError("Vulnerability must be a dictionary.")

        cve_id = vulnerability.get("cve_id")

        if not isinstance(cve_id, str) or not cve_id.strip():
            raise ValueError("CVE ID is required.")

        result = self.db.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, description, cvss_version, cvss_score,
                severity, cvss_vector, published, last_modified,
                vulnerability_status, references_json,
                weaknesses_json, configurations_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                description = excluded.description,
                cvss_version = excluded.cvss_version,
                cvss_score = excluded.cvss_score,
                severity = excluded.severity,
                cvss_vector = excluded.cvss_vector,
                published = excluded.published,
                last_modified = excluded.last_modified,
                vulnerability_status = excluded.vulnerability_status,
                references_json = excluded.references_json,
                weaknesses_json = excluded.weaknesses_json,
                configurations_json = excluded.configurations_json
            """,
            (
                cve_id.strip().upper(),
                vulnerability.get("description"),
                vulnerability.get("cvss_version"),
                vulnerability.get("cvss_score"),
                vulnerability.get("severity"),
                vulnerability.get("cvss_vector"),
                vulnerability.get("published"),
                vulnerability.get("last_modified"),
                vulnerability.get("vulnerability_status"),
                json.dumps(vulnerability.get("references", [])),
                json.dumps(vulnerability.get("weaknesses", [])),
                json.dumps(vulnerability.get("configurations", []))
            )
        )

        return self.db.fetch_one(
            "SELECT * FROM vulnerabilities WHERE cve_id = ?",
            (cve_id.strip().upper(),)
        )

    
    def link_vulnerability_to_service(
        self,
        scan_id,
        service_id,
        vulnerability_id,
        match_status,
        risk_score=None,
        severity=None,
        assessment_status=None,
        match_reason=None,
        evidence_level=None
    ):
        if match_status not in {
            "affected", "not_affected",
            "potential", "not_matched"
        }:
            raise ValueError("Invalid vulnerability match status.")

        self.db.execute(
            """
            INSERT INTO scan_vulnerabilities (
                scan_id,
                service_id,
                vulnerability_id,
                match_status,
                risk_score,
                severity,
                assessment_status,
                match_reason,
                evidence_level
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, service_id, vulnerability_id)
            DO UPDATE SET
                match_status = excluded.match_status,
                risk_score = excluded.risk_score,
                severity = excluded.severity,
                assessment_status = excluded.assessment_status,
                match_reason = excluded.match_reason,
                evidence_level = excluded.evidence_level
            """,
            (
                scan_id,
                service_id,
                vulnerability_id,
                match_status,
                risk_score,
                severity,
                assessment_status,
                match_reason,
                evidence_level
            )
        )


    def get_scan_vulnerabilities(self, scan_id):
        return self.db.fetch_all(
            """
            SELECT
                sv.*,
                v.cve_id,
                v.description,
                v.cvss_version,
                v.cvss_score,
                s.port,
                s.product,
                s.version
            FROM scan_vulnerabilities sv
            JOIN vulnerabilities v
                ON sv.vulnerability_id = v.id
            JOIN services s
                ON sv.service_id = s.id
            WHERE sv.scan_id = ?
            ORDER BY sv.risk_score DESC
            """,
            (scan_id,)
        )

    # --------------------------------------------------
    # REPORT OPERATIONS
    # --------------------------------------------------

    def create_report(
        self,
        scan_id,
        report_type,
        filename,
        filepath
    ):
        if report_type not in {"pdf", "csv"}:
            raise ValueError("Report type must be pdf or csv.")

        if not filename or not filepath:
            raise ValueError("Report filename and filepath are required.")

        result = self.db.execute(
            """
            INSERT INTO reports (
                scan_id, report_type, filename, filepath, status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                report_type,
                filename,
                filepath,
                "completed"
            )
        )

        return self.db.fetch_one(
            "SELECT * FROM reports WHERE id = ?",
            (result["lastrowid"],)
        )

    def get_reports(self, scan_id=None, report_type=None):
        query = "SELECT * FROM reports WHERE 1=1"
        parameters = []

        if scan_id is not None:
            query += " AND scan_id = ?"
            parameters.append(scan_id)

        if report_type is not None:
            if report_type not in {"pdf", "csv"}:
                raise ValueError("Invalid report type.")

            query += " AND report_type = ?"
            parameters.append(report_type)

        query += " ORDER BY id DESC"

        return self.db.fetch_all(query, tuple(parameters))

    # --------------------------------------------------
    # DASHBOARD STATISTICS
    # --------------------------------------------------

    def get_dashboard_stats(self):
        scans = self.db.fetch_one(
            "SELECT COUNT(*) AS total FROM scans"
        )

        hosts = self.db.fetch_one(
            "SELECT COUNT(*) AS total FROM hosts"
        )

        ports = self.db.fetch_one(
            """
            SELECT COUNT(*) AS total
            FROM services
            WHERE state = 'open'
            """
        )

        severity_rows = self.db.fetch_all(
            """
            SELECT LOWER(COALESCE(severity, 'unknown')) AS severity,
                   COUNT(*) AS total
            FROM scan_vulnerabilities
            GROUP BY LOWER(COALESCE(severity, 'unknown'))
            """
        )

        severity = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "unknown": 0
        }

        for row in severity_rows:
            key = row["severity"]

            if key in severity:
                severity[key] = row["total"]

        return {
            "total_scans": scans["total"],
            "total_hosts": hosts["total"],
            "total_open_ports": ports["total"],
            "total_vulnerabilities": sum(severity.values()),
            "severity": severity
        }
