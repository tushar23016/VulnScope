
import os
import re
import time

import requests


class CVEService:
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    REQUEST_TIMEOUT = 20
    MAX_RESULTS = 20
    MIN_REQUEST_INTERVAL = 6

    def __init__(self, api_key=None):
        self.api_key = (
            api_key
            or os.environ.get("NVD_API_KEY")
        )

        self.session = requests.Session()
        self.last_request_time = 0

        self.headers = {
            "User-Agent": "VulnScope/1.0"
        }

        if self.api_key:
            self.headers["apiKey"] = self.api_key

    @staticmethod
    def validate_cve_id(cve_id):
        if not isinstance(cve_id, str):
            return False

        return bool(
            re.fullmatch(
                r"CVE-\d{4}-\d{4,}",
                cve_id.strip(),
                re.IGNORECASE
            )
        )

    def _make_request(self, params):
        elapsed = time.monotonic() - self.last_request_time

        if elapsed < self.MIN_REQUEST_INTERVAL:
            time.sleep(self.MIN_REQUEST_INTERVAL - elapsed)

        try:
            response = self.session.get(
                self.BASE_URL,
                params=params,
                headers=self.headers,
                timeout=self.REQUEST_TIMEOUT
            )

            self.last_request_time = time.monotonic()

            if response.status_code == 404:
                return {
                    "success": True,
                    "data": [],
                    "total_results": 0,
                    "message": "No CVE records found."
                }

            if response.status_code == 429:
                raise RuntimeError(
                    "NVD rate limit reached. Please wait before retrying."
                )

            response.raise_for_status()

            return response.json()

        except requests.exceptions.Timeout as error:
            raise RuntimeError(
                "NVD API request timed out."
            ) from error

        except requests.exceptions.HTTPError as error:
            raise RuntimeError(
                f"NVD API HTTP error: {error}"
            ) from error

        except requests.exceptions.RequestException as error:
            raise RuntimeError(
                f"Unable to connect to NVD API: {error}"
            ) from error

        except ValueError as error:
            raise RuntimeError(
                "NVD returned an invalid JSON response."
            ) from error

    @staticmethod
    def _extract_description(cve):
        descriptions = cve.get("descriptions", [])

        for description in descriptions:
            if description.get("lang") == "en":
                return description.get("value")

        return None

    @staticmethod
    def _extract_cvss(cve):
        metrics = cve.get("metrics", {})

        metric_sources = [
            "cvssMetricV40",
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV2"
        ]

        for metric_name in metric_sources:
            metric_list = metrics.get(metric_name, [])

            if not metric_list:
                continue

            metric = metric_list[0]
            cvss_data = metric.get("cvssData", {})

            score = cvss_data.get("baseScore")
            severity = (
                cvss_data.get("baseSeverity")
                or metric.get("baseSeverity")
            )

            return {
                "cvss_version": cvss_data.get("version"),
                "cvss_score": score,
                "severity": severity,
                "vector": cvss_data.get("vectorString")
            }

        return {
            "cvss_version": None,
            "cvss_score": None,
            "severity": None,
            "vector": None
        }

    @staticmethod
    def _extract_references(cve):
        references = []

        for reference in cve.get("references", []):
            url = reference.get("url")

            if url:
                references.append({
                    "url": url,
                    "source": reference.get("source"),
                    "tags": reference.get("tags", [])
                })

        return references

    def normalize_cve(self, cve):
        if not isinstance(cve, dict):
            raise ValueError("Invalid CVE record.")

        cvss = self._extract_cvss(cve)

        return {
            "cve_id": cve.get("id"),
            "description": self._extract_description(cve),
            "cvss_version": cvss["cvss_version"],
            "cvss_score": cvss["cvss_score"],
            "severity": cvss["severity"],
            "cvss_vector": cvss["vector"],
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "vulnerability_status": cve.get("vulnStatus"),
            "references": self._extract_references(cve),
            "weaknesses": cve.get("weaknesses", []),
            "configurations": cve.get("configurations", [])
        }

    def search_by_id(self, cve_id):
        if not self.validate_cve_id(cve_id):
            raise ValueError("Invalid CVE ID format.")

        response = self._make_request({
            "cveId": cve_id.strip().upper()
        })

        if "success" in response:
            return response

        vulnerabilities = response.get("vulnerabilities", [])

        if not vulnerabilities:
            return {
                "success": True,
                "data": None,
                "message": "CVE not found in NVD."
            }

        cve = vulnerabilities[0].get("cve", {})

        return {
            "success": True,
            "data": self.normalize_cve(cve),
            "message": "CVE retrieved successfully."
        }

    def search_by_keyword(self, keyword, results_per_page=20):
        if not isinstance(keyword, str) or not keyword.strip():
            raise ValueError("Search keyword cannot be empty.")

        if (
            isinstance(results_per_page, bool)
            or not isinstance(results_per_page, int)
            or not 1 <= results_per_page <= 2000
        ):
            raise ValueError(
                "Results per page must be between 1 and 2000."
            )

        response = self._make_request({
            "keywordSearch": keyword.strip(),
            "resultsPerPage": results_per_page,
            "noRejected": ""
        })

        if "success" in response:
            return response

        vulnerabilities = response.get("vulnerabilities", [])

        results = [
            self.normalize_cve(item.get("cve", {}))
            for item in vulnerabilities
        ]

        return {
            "success": True,
            "data": results,
            "total_results": response.get("totalResults", 0),
            "message": "CVE search completed successfully."
        }

    def close(self):
        self.session.close()
