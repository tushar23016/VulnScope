
import logging
import threading
import time

from core.services.scanner import NmapScanner
from core.services.service_analyzer import ServiceAnalyzer
from core.services.cve_service import CVEService
from core.services.vulnerability_engine import VulnerabilityEngine
from core.database.models import DatabaseModels


logger = logging.getLogger(__name__)


class ScanCancelledError(Exception):
    """Raised when a scan is cancelled by the user."""


class ScanOrchestrator:
    """
    Coordinates the complete VulnScope network assessment pipeline.

    Workflow:
        1. Validate scan configuration.
        2. Create scan database record.
        3. Execute Nmap scan.
        4. Identify discovered host.
        5. Analyze discovered services.
        6. Search NVD for CVE candidates.
        7. Evaluate CVE applicability.
        8. Calculate vulnerability risk.
        9. Save findings to the database.
        10. Return structured assessment results.

    CVE findings are assessment indicators, not proof
    of exploitability.
    """

    def __init__(
        self,
        scanner=None,
        service_analyzer=None,
        cve_service=None,
        vulnerability_engine=None,
        database=None
    ):
        self.scanner = scanner or NmapScanner()

        self.service_analyzer = (
            service_analyzer or ServiceAnalyzer()
        )

        self.cve_service = (
            cve_service or CVEService()
        )

        self.vulnerability_engine = (
            vulnerability_engine or VulnerabilityEngine()
        )

        self.database = database or DatabaseModels()

        self.cancel_event = threading.Event()

    # --------------------------------------------------
    # CANCELLATION
    # --------------------------------------------------

    def cancel_scan(self):
        """
        Request cancellation of the current assessment.

        Also attempts to terminate the active Nmap process.
        """

        self.cancel_event.set()

        cancel_method = getattr(
            self.scanner,
            "cancel_scan",
            None
        )

        if callable(cancel_method):
            try:
                cancel_method()
            except Exception:
                logger.exception(
                    "Unable to terminate the active Nmap process."
                )

    def _check_cancelled(self):
        """Stop processing when cancellation is requested."""

        if self.cancel_event.is_set():
            raise ScanCancelledError(
                "Scan cancelled by user."
            )

    # --------------------------------------------------
    # RESULT HELPERS
    # --------------------------------------------------

    @staticmethod
    def _empty_results():
        return {
            "services": [],
            "vulnerabilities": [],
            "cve_search_failures": [],
            "total_open_ports": 0,
            "total_vulnerability_findings": 0,
            "total_affected": 0,
            "total_potential": 0
        }

    def _update_scan_status(
        self,
        scan_id,
        status,
        **extra_fields
    ):
        if scan_id is None:
            return

        try:
            self.database.update_scan(
                scan_id,
                status=status,
                completed_at=self.database.current_time(),
                **extra_fields
            )

        except Exception:
            logger.exception(
                "Unable to update scan status to %s.",
                status
            )

    # --------------------------------------------------
    # MAIN SCAN ORCHESTRATION
    # --------------------------------------------------

    def run_scan(
        self,
        target,
        port_range="1-1000",
        profile="Service Detection"
    ):
        """
        Execute a complete network vulnerability assessment.

        Returns structured scan, service and vulnerability data.
        """

        start_time = time.monotonic()

        scan_id = None
        hostname = None

        results = self._empty_results()

        # Cache repeated product/version searches within this scan.
        cve_cache = {}

        try:
            
            

            # ------------------------------------------
            # 1. VALIDATE SCAN INPUT
            # ------------------------------------------

            if not self.scanner.validate_target(target):
                raise ValueError(
                    "Only authorized private IP addresses "
                    "and localhost are allowed."
                )

            if not self.scanner.validate_ports(port_range):
                raise ValueError("Invalid port range.")

            self._check_cancelled()

            # ------------------------------------------
            # 2. VALIDATE SCAN PROFILE
            # ------------------------------------------

            profile_config = self.scanner.get_scan_profile(
                profile
            )

            scan_type = profile_config["scan_type"]

            # ------------------------------------------
            # 3. CREATE DATABASE SCAN RECORD
            # ------------------------------------------

            scan_record = self.database.create_scan(
                target=target,
                scan_type=scan_type,
                port_range=port_range
            )

            scan_id = scan_record["id"]

            self._check_cancelled()

            # ------------------------------------------
            # 4. EXECUTE NMAP SCAN
            # ------------------------------------------

            logger.info(
                "Starting Nmap scan for target %s",
                target
            )

            scan_response = self.scanner.scan_target(
                target=target,
                port_range=port_range,
                profile=profile
            )

            self._check_cancelled()

            if not isinstance(scan_response, dict):
                raise RuntimeError(
                    "Nmap returned an invalid response."
                )

            if not scan_response.get("success"):
                raise RuntimeError(
                    scan_response.get(
                        "message",
                        "Nmap scan was unsuccessful."
                    )
                )

            scan_data = scan_response.get("data", {})

            if not isinstance(scan_data, dict):
                raise RuntimeError(
                    "Nmap returned invalid scan data."
                )

            open_ports = scan_data.get("open_ports", [])

            if not isinstance(open_ports, list):
                raise RuntimeError(
                    "Nmap returned an invalid open-port list."
                )

            hostname = scan_data.get("hostname")
            host_status = scan_data.get("status", "unknown")

            # ------------------------------------------
            # 5. SAVE DISCOVERED HOST
            # ------------------------------------------

            self._check_cancelled()

            host_record = self.database.get_or_create_host(
                ip_address=target,
                hostname=hostname,
                status=host_status
            )

            if not host_record:
                raise RuntimeError(
                    "Unable to create or retrieve host record."
                )

            host_id = host_record["id"]

            self.database.link_host_to_scan(
                scan_id,
                host_id
            )

            # ------------------------------------------
            # 6. ANALYZE DISCOVERED SERVICES
            # ------------------------------------------

            for service_data in open_ports:

                self._check_cancelled()

                analyzed_service = (
                    self.service_analyzer.analyze_service(
                        service_data
                    )
                )

                results["services"].append(
                    analyzed_service
                )

                # Save service information.
                service_record = self.database.add_service(
                    scan_id=scan_id,
                    host_id=host_id,
                    service=analyzed_service
                )

                if not service_record:
                    raise RuntimeError(
                        "Unable to save discovered service."
                    )

                service_id = service_record["id"]

                product = analyzed_service.get("product")

                if not product:
                    logger.info(
                        "Skipping CVE search because product "
                        "identification is unavailable on port %s.",
                        analyzed_service.get("port")
                    )
                    continue

                # --------------------------------------
                # 7. PREPARE CVE SEARCH
                # --------------------------------------

                version = (
                    analyzed_service.get("original_version")
                    or analyzed_service.get("version")
                )

                keyword = product

                if version:
                    keyword = f"{product} {version}"

                cache_key = keyword.strip().lower()

                # --------------------------------------
                # 8. SEARCH NVD
                # --------------------------------------

                if cache_key not in cve_cache:

                    self._check_cancelled()

                    try:
                        logger.info(
                            "Searching NVD for %s",
                            keyword
                        )

                        cve_response = (
                            self.cve_service.search_by_keyword(
                                keyword=keyword,
                                results_per_page=20
                            )
                        )

                        if not isinstance(cve_response, dict):
                            raise RuntimeError(
                                "NVD returned an invalid response."
                            )

                        if not cve_response.get("success"):
                            raise RuntimeError(
                                cve_response.get(
                                    "message",
                                    "NVD search failed."
                                )
                            )

                        cve_records = cve_response.get("data", [])

                        if cve_records is None:
                            cve_records = []

                        if not isinstance(cve_records, list):
                            raise RuntimeError(
                                "NVD returned an invalid CVE list."
                            )

                        cve_cache[cache_key] = cve_records

                    except Exception as error:

                        logger.warning(
                            "NVD search failed for %s: %s",
                            product,
                            error
                        )

                        results["cve_search_failures"].append({
                            "product": product,
                            "port": analyzed_service.get("port"),
                            "keyword": keyword,
                            "error": str(error)
                        })

                        # Continue processing other services.
                        continue

                cve_records = cve_cache[cache_key]

                # --------------------------------------
                # 9. ASSESS CVE CANDIDATES
                # --------------------------------------

                for cve_record in cve_records:

                    self._check_cancelled()

                    if not isinstance(cve_record, dict):
                        continue

                    try:
                        if cve_record.get("cve_id") == "CVE-2011-2523":
                            print("\n========== VULNSCOPE CVE DEBUG ==========")
                            print("SERVICE:", analyzed_service)
                            print("CVE ID:", cve_record.get("cve_id"))
                            print("CONFIGURATIONS TYPE:", type(cve_record.get("configurations")))
                            print("CONFIGURATIONS:", cve_record.get("configurations"))
                            print("=========================================\n")
                        assessment = (
                            self.vulnerability_engine.assess_cve(
                                service=analyzed_service,
                                cve_record=cve_record
                            )
                        )

                    except Exception as error:

                        logger.warning(
                            "CVE assessment failed for %s: %s",
                            cve_record.get("cve_id"),
                            error,
                            exc_info=True
                        )

                        continue

                    match_status = assessment.get(
                        "match_status"
                    )

                    # Only preserve findings that are affected
                    # or require further investigation.
                    if match_status not in {
                        "affected",
                        "potential"
                    }:
                        continue

                    cve_id = assessment.get("cve_id")

                    if not cve_id:
                        continue

                    # ----------------------------------
                    # 10. SAVE CVE INFORMATION
                    # ----------------------------------

                    vulnerability_record = (
                        self.database.save_vulnerability({
                            "cve_id": cve_id,
                            "description": cve_record.get(
                                "description"
                            ),
                            "cvss_version": cve_record.get(
                                "cvss_version"
                            ),
                            "cvss_score": cve_record.get(
                                "cvss_score"
                            ),
                            "severity": assessment.get(
                                "severity"
                            ),
                            "cvss_vector": cve_record.get(
                                "cvss_vector"
                            ),
                            "published": cve_record.get(
                                "published"
                            ),
                            "last_modified": cve_record.get(
                                "last_modified"
                            ),
                            "vulnerability_status": cve_record.get(
                                "vulnerability_status"
                            ),
                            "references": cve_record.get(
                                "references",
                                []
                            ),
                            "weaknesses": cve_record.get(
                                "weaknesses",
                                []
                            ),
                            "configurations": cve_record.get(
                                "configurations",
                                []
                            )
                        })
                    )

                    if not vulnerability_record:
                        raise RuntimeError(
                            f"Unable to save CVE record: {cve_id}"
                        )

                    vulnerability_id = vulnerability_record["id"]

                    # ----------------------------------
                    # 11. LINK CVE TO DISCOVERED SERVICE
                    # ----------------------------------

                    self.database.link_vulnerability_to_service(
                        scan_id=scan_id,
                        service_id=service_id,
                        vulnerability_id=vulnerability_id,
                        match_status=match_status,
                        risk_score=assessment.get("risk_score"),
                        severity=assessment.get("severity"),
                        assessment_status=assessment.get("assessment_status"),
                        match_reason=assessment.get("match_reason"),
                        evidence_level=assessment.get("evidence_level")
                    )

                    # ----------------------------------
                    # 12. COLLECT FINDINGS
                    # ----------------------------------

                    finding = {
                        "cve_id": cve_id,
                        "service": product,
                        "port": analyzed_service.get("port"),
                        "protocol": analyzed_service.get("protocol"),
                        "product": product,
                        "vendor": analyzed_service.get("vendor"),
                        "version": version,
                        "match_status": match_status,
                        "assessment_status": assessment.get(
                            "assessment_status"
                        ),
                        "match_reason": assessment.get("match_reason"),
                        "evidence_level": assessment.get("evidence_level"),
                        "risk_score": assessment.get("risk_score"),
                        "severity": assessment.get("severity"),
                        "risk_status": assessment.get("risk_status"),
                        "cvss_version": assessment.get("cvss_version"),
                        "cvss_vector": assessment.get("cvss_vector"),
                        "published": assessment.get("published"),
                        "description": assessment.get(
                            "description",
                            ""
                        ),
                        "references": assessment.get(
                            "references",
                            []
                        )
                    }

                    results["vulnerabilities"].append(finding)

            # ------------------------------------------
            # 13. CALCULATE SUMMARY
            # ------------------------------------------

            results["total_open_ports"] = len(
                results["services"]
            )

            results["total_vulnerability_findings"] = len(
                results["vulnerabilities"]
            )

            results["total_affected"] = sum(
                1 for finding in results["vulnerabilities"]
                if finding["match_status"] == "affected"
            )

            results["total_potential"] = sum(
                1 for finding in results["vulnerabilities"]
                if finding["match_status"] == "potential"
            )

            # ------------------------------------------
            # 14. UPDATE SCAN DATABASE RECORD
            # ------------------------------------------

            duration = round(
                time.monotonic() - start_time,
                2
            )

            self.database.update_scan(
                scan_id,
                status="completed",
                hostname=hostname,
                completed_at=self.database.current_time(),
                scan_duration=duration
            )

            logger.info(
                "Assessment completed for %s in %s seconds.",
                target,
                duration
            )

            # ------------------------------------------
            # 15. RETURN COMPLETE ASSESSMENT
            # ------------------------------------------

            return {
                "success": True,
                "scan_id": scan_id,
                "target": target,
                "hostname": hostname,
                "status": "completed",
                "scan_profile": profile,
                "scan_type": scan_type,
                "port_range": port_range,
                "scan_duration": duration,

                **results,

                "scan_data": scan_data,

                "message": (
                    "Network vulnerability assessment completed."
                )
            }

        # --------------------------------------------------
        # CANCELLATION HANDLING
        # --------------------------------------------------

        except ScanCancelledError as error:

            duration = round(
                time.monotonic() - start_time,
                2
            )

            self._update_scan_status(
                scan_id,
                "cancelled",
                scan_duration=duration,
                error_message=str(error)
            )

            logger.info(
                "Scan cancelled for target %s.",
                target
            )

            return {
                "success": False,
                "scan_id": scan_id,
                "target": target,
                "hostname": hostname,
                "status": "cancelled",
                "scan_duration": duration,

                **results,

                "message": "Scan cancelled by user.",
                "error": str(error)
            }

        # --------------------------------------------------
        # GENERAL ERROR HANDLING
        # --------------------------------------------------

        except Exception as error:

            duration = round(
                time.monotonic() - start_time,
                2
            )

            logger.exception(
                "Scan orchestration failed for target %s.",
                target
            )

            self._update_scan_status(
                scan_id,
                "failed",
                scan_duration=duration,
                error_message=str(error)
            )

            return {
                "success": False,
                "scan_id": scan_id,
                "target": target,
                "hostname": hostname,
                "status": "failed",
                "scan_duration": duration,

                **results,

                "message": "Network vulnerability assessment failed.",
                "error": str(error)
            }

    # --------------------------------------------------
    # RESOURCE CLEANUP
    # --------------------------------------------------

    def close(self):
        """Close resources used by the orchestrator."""

        close_method = getattr(
            self.cve_service,
            "close",
            None
        )

        if callable(close_method):
            try:
                close_method()
            except Exception:
                logger.exception(
                    "Unable to close CVE service."
                )
