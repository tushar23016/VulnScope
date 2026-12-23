
import ipaddress
import re
import shutil
import socket
import subprocess
import threading
import time

import nmap

from config import Config


class NmapScanner:
    """
    Nmap scanning engine for VulnScope.

    Supports authorized scanning of:
    - Private IPv4 and IPv6 addresses
    - Public IPv4 and IPv6 addresses
    - Localhost
    - Valid hostnames resolving to allowed IP addresses

    Features:
    - Target validation and DNS resolution
    - Port validation
    - Multiple scan profiles
    - Service and version detection
    - Process-level scan cancellation
    - Scan timeout handling
    """

    def __init__(self):
        self.nmap_path = Config.NMAP_PATH
        self.timeout = Config.SCAN_TIMEOUT

        self.scanner = None
        self.nmap_executable = None

        self.process = None
        self.process_lock = threading.Lock()
        self.cancel_event = threading.Event()

    # ==========================================
    # NMAP INITIALIZATION
    # ==========================================

    def initialize_scanner(self):
        """Check Nmap availability and initialize the parser."""

        nmap_executable = shutil.which(self.nmap_path)

        if not nmap_executable:
            raise RuntimeError(
                "Nmap was not found. Install Nmap or configure NMAP_PATH."
            )

        try:
            self.nmap_executable = nmap_executable

            self.scanner = nmap.PortScanner(
                nmap_search_path=(nmap_executable,)
            )

            return True

        except nmap.PortScannerError as error:
            raise RuntimeError(
                f"Unable to initialize Nmap: {error}"
            ) from error

    # ==========================================
    # TARGET VALIDATION
    # ==========================================

    @staticmethod
    def _is_allowed_address(address):
        """
        Allow private, loopback and globally routable addresses.

        Reject multicast, unspecified, link-local and reserved addresses.
        """

        return (
            (address.is_private or address.is_loopback or address.is_global)
            and not address.is_multicast
            and not address.is_unspecified
            and not address.is_link_local
            and not address.is_reserved
        )

    @classmethod
    def resolve_target(cls, target):
        """Resolve and validate an IP address or hostname."""

        if not isinstance(target, str):
            raise ValueError("Target must be a valid IP address or hostname.")

        target = target.strip()

        if not target:
            raise ValueError("Target cannot be empty.")

        # First check whether the input is an IP address.
        try:
            address = ipaddress.ip_address(target)

        except ValueError:
            address = None

        if address is not None:

            if not cls._is_allowed_address(address):
                raise ValueError(
                    "The supplied IP address is not allowed."
                )

            return str(address)

        # Validate hostname format.
        hostname = target.rstrip(".")

        if len(hostname) > 253:
            raise ValueError("Hostname is too long.")

        labels = hostname.split(".")

        if not all(
            re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",
                label
            )
            for label in labels
        ):
            raise ValueError("Invalid hostname.")

        # Resolve hostname.
        try:
            addresses = socket.getaddrinfo(
                hostname,
                None,
                type=socket.SOCK_STREAM
            )

        except socket.gaierror as error:
            raise ValueError(
                f"Unable to resolve hostname: {hostname}"
            ) from error

        # Prefer a globally routable address, then an allowed private address.
        resolved_addresses = []

        for result in addresses:

            resolved_ip = result[4][0]
            address = ipaddress.ip_address(resolved_ip)

            if cls._is_allowed_address(address):
                resolved_addresses.append(address)

        if not resolved_addresses:
            raise ValueError(
                "Hostname does not resolve to an allowed IP address."
            )

        public_addresses = [
            address for address in resolved_addresses
            if address.is_global
        ]

        selected_address = (
            public_addresses[0]
            if public_addresses
            else resolved_addresses[0]
        )

        return str(selected_address)

    @classmethod
    def validate_target(cls, target):
        """Return True when the target resolves to an allowed address."""

        try:
            cls.resolve_target(target)
            return True

        except ValueError:
            return False

    # ==========================================
    # PORT RANGE VALIDATION
    # ==========================================

    @staticmethod
    def validate_ports(port_range):

        if not isinstance(port_range, str):
            return False

        if not port_range or len(port_range) > 1000:
            return False

        parts = port_range.split(",")

        if len(parts) > 100:
            return False

        for part in parts:

            if not part:
                return False

            if "-" in part:

                if part.count("-") != 1:
                    return False

                start, end = part.split("-")

                if not start.isdigit() or not end.isdigit():
                    return False

                start = int(start)
                end = int(end)

                if not (1 <= start <= end <= 65535):
                    return False

            else:

                if not part.isdigit():
                    return False

                port = int(part)

                if not (1 <= port <= 65535):
                    return False

        return True

    # ==========================================
    # NMAP AVAILABILITY
    # ==========================================

    def check_nmap(self):
        """Return Nmap installation information."""

        self.initialize_scanner()

        return {
            "available": True,
            "version": self.scanner.nmap_version(),
            "executable": self.nmap_executable
        }

    # ==========================================
    # SCAN RESULT PARSER
    # ==========================================

    def parse_results(self, target):

        if self.scanner is None:
            raise RuntimeError("Scanner is not initialized.")

        if target not in self.scanner.all_hosts():
            return {
                "target": target,
                "status": "not_found",
                "hostname": None,
                "open_ports": [],
                "total_open_ports": 0
            }

        host_data = self.scanner[target]

        hostname = None

        hostnames = host_data.hostname()

        if hostnames:
            hostname = hostnames

        open_ports = []

        for protocol in host_data.all_protocols():

            ports = host_data[protocol].keys()

            for port in sorted(ports):

                port_data = host_data[protocol][port]

                if port_data.get("state") != "open":
                    continue

                open_ports.append({
                    "port": port,
                    "protocol": protocol,
                    "state": port_data.get("state"),
                    "service": port_data.get("name"),
                    "product": port_data.get("product"),
                    "version": port_data.get("version"),
                    "extrainfo": port_data.get("extrainfo"),
                    "tunnel": port_data.get("tunnel")
                })

        return {
            "target": target,
            "status": host_data.state(),
            "hostname": hostname,
            "open_ports": open_ports,
            "total_open_ports": len(open_ports)
        }

    # ==========================================
    # SCAN PROFILE CONFIGURATION
    # ==========================================

    @staticmethod
    def get_scan_profile(profile):
        """Return Nmap arguments for the selected profile."""

        profiles = {
            "Basic Scan": {
                "arguments": "-T3",
                "scan_type": "Basic Port Scan"
            },

            "Service Detection": {
                "arguments": "-sV -T3",
                "scan_type": "Service and Version Detection"
            },

            "Quick Scan": {
                "arguments": "-T4",
                "scan_type": "Quick Port Scan"
            }
        }

        if profile not in profiles:
            raise ValueError("Invalid scan profile.")

        return profiles[profile]

    # ==========================================
    # SCAN CANCELLATION
    # ==========================================

    def cancel_scan(self):
        """Request cancellation of the active Nmap process."""

        self.cancel_event.set()

        with self.process_lock:
            process = self.process

            if process is not None and process.poll() is None:
                try:
                    process.terminate()
                except OSError:
                    pass

    # ==========================================
    # PROCESS TERMINATION
    # ==========================================

    @staticmethod
    def terminate_process(process):
        """Terminate Nmap and force cleanup if necessary."""

        if process.poll() is not None:
            return

        try:
            process.terminate()

            try:
                process.wait(timeout=3)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        except OSError:
            if process.poll() is None:
                process.kill()
                process.wait()

    # ==========================================
    # EXECUTE NETWORK SCAN
    # ==========================================

    def scan_target(
        self,
        target,
        port_range="1-1000",
        profile="Service Detection"
    ):
        """
        Execute an authorized Nmap scan with cancellation
        and timeout handling.
        """

        if not isinstance(target, str):
            raise ValueError("Target must be a string.")

        target = target.strip()

        # Validate and resolve target.
        resolved_target = self.resolve_target(target)

        if not self.validate_ports(port_range):
            raise ValueError("Invalid port range.")

        profile_config = self.get_scan_profile(profile)

        if self.cancel_event.is_set():
            raise RuntimeError("Scan cancelled.")

        self.initialize_scanner()

        start_time = time.monotonic()

        command = [
            self.nmap_executable,
            "-Pn",
            "-oX",
            "-",
            "-p",
            port_range,
            *profile_config["arguments"].split(),
            resolved_target
        ]

        process = None

        try:

            if self.cancel_event.is_set():
                raise RuntimeError("Scan cancelled.")

            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace"
            )

            with self.process_lock:
                self.process = process

                # Handle cancellation during process startup.
                if self.cancel_event.is_set():
                    self.terminate_process(process)

            stdout = None
            stderr = None

            # Wait for Nmap without blocking cancellation checks.
            while True:

                if self.cancel_event.is_set():
                    self.terminate_process(process)
                    raise RuntimeError("Scan cancelled.")

                elapsed = time.monotonic() - start_time

                if elapsed >= self.timeout:
                    self.terminate_process(process)

                    raise TimeoutError(
                        "Nmap scan exceeded the configured timeout."
                    )

                try:
                    stdout, stderr = process.communicate(
                        timeout=min(0.2, self.timeout - elapsed)
                    )

                    break

                except subprocess.TimeoutExpired:
                    continue

            if self.cancel_event.is_set():
                raise RuntimeError("Scan cancelled.")

            if process.returncode != 0:
                raise RuntimeError(
                    stderr.strip() or "Nmap scanning failed."
                )

            # Parse XML output using python-nmap.
            self.scanner.analyse_nmap_xml_scan(stdout)

            results = self.parse_results(resolved_target)

            results["target"] = target
            results["resolved_target"] = resolved_target

            results["scan_duration"] = round(
                time.monotonic() - start_time, 2
            )

            results["scan_type"] = profile_config["scan_type"]
            results["scan_profile"] = profile
            results["port_range"] = port_range

            return {
                "success": True,
                "data": results,
                "message": "Network scan completed successfully."
            }

        except subprocess.TimeoutExpired as error:

            if process is not None:
                self.terminate_process(process)

            raise TimeoutError(
                "Nmap scan exceeded the configured timeout."
            ) from error

        except OSError as error:

            raise RuntimeError(
                f"Unable to execute Nmap: {error}"
            ) from error

        finally:

            if process is not None and process.poll() is None:
                self.terminate_process(process)

            with self.process_lock:
                self.process = None
