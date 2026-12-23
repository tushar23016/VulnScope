
class RiskEngine:
    """
    Calculates risk scores and severity levels for vulnerability findings.
    """

    SEVERITY_LEVELS = {
        "critical": {"min": 9.0, "max": 10.0},
        "high": {"min": 7.0, "max": 8.9},
        "medium": {"min": 4.0, "max": 6.9},
        "low": {"min": 0.1, "max": 3.9},
        "informational": {"min": 0.0, "max": 0.0}
    }

    def calculate_score(self, cvss_score):
        if isinstance(cvss_score, bool):
            raise ValueError("CVSS score must be a number.")

        try:
            score = float(cvss_score)
        except (TypeError, ValueError):
            raise ValueError("CVSS score must be a valid number.")

        if not 0.0 <= score <= 10.0:
            raise ValueError("CVSS score must be between 0.0 and 10.0.")

        return round(score, 1)

    def get_severity(self, risk_score):
        score = self.calculate_score(risk_score)

        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"

        return "informational"

    def assess_vulnerability(self, vulnerability):
        if not isinstance(vulnerability, dict):
            raise ValueError("Vulnerability must be a dictionary.")

        cvss_score = vulnerability.get("cvss_score")

        if cvss_score is None:
            return {
                **vulnerability,
                "risk_score": None,
                "severity": "unknown",
                "risk_status": "unrated"
            }

        risk_score = self.calculate_score(cvss_score)

        return {
            **vulnerability,
            "risk_score": risk_score,
            "severity": self.get_severity(risk_score),
            "risk_status": "rated"
        }

    def assess_vulnerabilities(self, vulnerabilities):
        if not isinstance(vulnerabilities, list):
            raise ValueError("Vulnerabilities must be provided as a list.")

        return [
            self.assess_vulnerability(vulnerability)
            for vulnerability in vulnerabilities
        ]
