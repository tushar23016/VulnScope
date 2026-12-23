
import threading

from PySide6.QtCore import QThread, Signal

from core.services.scan_orchestrator import ScanOrchestrator


class ScanWorker(QThread):

    scan_completed = Signal(dict)
    scan_failed = Signal(str)
    scan_cancelled = Signal()

    def __init__(self, target, port_range, profile):
        super().__init__()

        self.target = target
        self.port_range = port_range
        self.profile = profile

        self.orchestrator = None
        self.cancel_event = threading.Event()

    def request_cancel(self):
        """Request cancellation of the complete assessment."""

        self.cancel_event.set()

        if self.orchestrator is not None:
            self.orchestrator.cancel_scan()

    def run(self):
        try:
            # Check whether cancellation was requested before startup.
            if self.cancel_event.is_set():
                self.scan_cancelled.emit()
                return

            # Initialize the complete assessment pipeline.
            self.orchestrator = ScanOrchestrator()

            if self.cancel_event.is_set():
                self.orchestrator.cancel_scan()
                self.scan_cancelled.emit()
                return

            # Run Nmap, service analysis, CVE assessment and
            # database storage through the orchestrator.
            result = self.orchestrator.run_scan(
                target=self.target,
                port_range=self.port_range,
                profile=self.profile
            )

            if result.get("status") == "cancelled":
                self.scan_cancelled.emit()

            elif result.get("success"):
                self.scan_completed.emit(result)

            elif self.cancel_event.is_set():
                self.scan_cancelled.emit()

            else:
                self.scan_failed.emit(
                    result.get(
                        "error",
                        result.get(
                            "message",
                            "Vulnerability assessment failed."
                        )
                    )
                )

        except Exception as error:

            if self.cancel_event.is_set():
                self.scan_cancelled.emit()
            else:
                self.scan_failed.emit(str(error))

        finally:

            if self.orchestrator is not None:
                self.orchestrator.close()
                self.orchestrator = None
