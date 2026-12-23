
import re


class ServiceAnalyzer:
    """
    Normalizes service and software information
    detected by Nmap for VulnScope.

    Preserves original Nmap values while generating
    standardized service, product, vendor and version data.
    """

    PRODUCT_RULES = [
        {
            "pattern": r"\bapache\s+(?:httpd|http\s+server)\b",
            "product": "Apache HTTP Server",
            "vendor": "Apache"
        },
        {
            "pattern": r"\bopenssh\b",
            "product": "OpenSSH",
            "vendor": "OpenSSH"
        },
        {
            "pattern": r"\bvsftpd\b",
            "product": "vsftpd",
            "vendor": "vsftpd"
        },
        {
            "pattern": r"\b(?:isc\s+)?bind(?:\s+\d)?\b",
            "product": "BIND",
            "vendor": "ISC"
        },
        {
            "pattern": r"\bpostfix\b",
            "product": "Postfix",
            "vendor": "Postfix"
        },
        {
            "pattern": r"\bsamba\b",
            "product": "Samba",
            "vendor": "Samba"
        },
        {
            "pattern": r"\bnginx\b",
            "product": "NGINX",
            "vendor": "F5"
        },
        {
            "pattern": r"\bmysql\b",
            "product": "MySQL",
            "vendor": "Oracle"
        },
        {
            "pattern": r"\bmariadb\b",
            "product": "MariaDB",
            "vendor": "MariaDB Foundation"
        },
        {
            "pattern": r"\bpostgresql\b|\bpostgres\b",
            "product": "PostgreSQL",
            "vendor": "PostgreSQL Global Development Group"
        },
        {
            "pattern": r"\b(?:microsoft\s+)?iis\b",
            "product": "Internet Information Services",
            "vendor": "Microsoft"
        }
    ]

    SERVICE_ALIASES = {
        "domain": "dns",
        "netbios-ssn": "netbios",
        "ms-wbt-server": "rdp",
        "www": "http",
        "https-alt": "https",
        "microsoft-ds": "smb"
    }

    VERSION_PATTERN = re.compile(
        r"^v?(\d+(?:\.\d+)*(?:[-+~][A-Za-z0-9.-]+)?)",
        re.IGNORECASE
    )

    # --------------------------------------------------
    # SERVICE NORMALIZATION
    # --------------------------------------------------

    def normalize_service(self, service_name):
        """Normalize Nmap service names."""

        if not isinstance(service_name, str) or not service_name.strip():
            return "unknown"

        service = service_name.strip().lower()

        return self.SERVICE_ALIASES.get(service, service)

    # --------------------------------------------------
    # PRODUCT NORMALIZATION
    # --------------------------------------------------

    def normalize_product(self, product_name):
        """Identify standardized product and vendor names."""

        if not isinstance(product_name, str) or not product_name.strip():
            return {
                "product": None,
                "vendor": None
            }

        original = product_name.strip()

        for rule in self.PRODUCT_RULES:
            if re.search(
                rule["pattern"],
                original,
                re.IGNORECASE
            ):
                return {
                    "product": rule["product"],
                    "vendor": rule["vendor"]
                }

        return {
            "product": original,
            "vendor": None
        }

    # --------------------------------------------------
    # VERSION NORMALIZATION
    # --------------------------------------------------

    def normalize_version(self, version):
        """
        Extract a leading numeric version.

        Original version information is preserved separately.
        """

        if not isinstance(version, str) or not version.strip():
            return None

        original = version.strip()

        match = self.VERSION_PATTERN.match(original)

        if match:
            return match.group(1)

        return original

    # --------------------------------------------------
    # PORT VALIDATION
    # --------------------------------------------------

    def normalize_port(self, port):
        """Validate and normalize a TCP/UDP port number."""

        if port is None:
            return None

        try:
            port_number = int(port)
        except (TypeError, ValueError):
            return None

        if not 1 <= port_number <= 65535:
            return None

        return port_number

    # --------------------------------------------------
    # COMPLETE SERVICE ANALYSIS
    # --------------------------------------------------

    def analyze_service(self, service_data):
        """
        Analyze one service entry returned by Nmap.
        """

        if not isinstance(service_data, dict):
            raise ValueError("Service data must be a dictionary.")

        original_service = service_data.get("service")
        original_product = service_data.get("product")
        original_version = service_data.get("version")

        product_info = self.normalize_product(original_product)

        port = self.normalize_port(service_data.get("port"))

        return {
            "port": port,
            "protocol": service_data.get("protocol"),
            "state": service_data.get("state"),

            "service": self.normalize_service(original_service),

            "product": product_info["product"],
            "vendor": product_info["vendor"],

            "version": self.normalize_version(original_version),

            "original_service": original_service,
            "original_product": original_product,
            "original_version": original_version,

            "extrainfo": service_data.get("extrainfo"),
            "tunnel": service_data.get("tunnel")
        }

    # --------------------------------------------------
    # ANALYZE ALL SERVICES
    # --------------------------------------------------

    def analyze_services(self, services):
        """
        Normalize a list of Nmap service entries.

        Invalid individual entries are skipped and recorded
        rather than stopping the entire analysis.
        """

        if not isinstance(services, list):
            raise ValueError("Services must be provided as a list.")

        analyzed_services = []
        errors = []

        for index, service in enumerate(services):
            try:
                analyzed_services.append(
                    self.analyze_service(service)
                )

            except (ValueError, TypeError) as error:
                errors.append({
                    "index": index,
                    "error": str(error)
                })

        return {
            "success": True,
            "total": len(services),
            "analyzed": len(analyzed_services),
            "failed": len(errors),
            "services": analyzed_services,
            "errors": errors
        }
