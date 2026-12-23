
from datetime import datetime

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
)
from PySide6.QtCore import Qt

from core.database.models import DatabaseModels


class HostsPage(QWidget):

    def __init__(self):
        super().__init__()

        self.models = DatabaseModels()
        self.selected_host_id = None

        self.setup_ui()
        self.load_hosts()

    # -----------------------------------------
    # DATE FORMATTING
    # -----------------------------------------

    @staticmethod
    def format_timestamp(value):

        if not value:
            return "—"

        try:
            timestamp = datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            )

            if timestamp.tzinfo is not None:
                timestamp = timestamp.astimezone()

            return timestamp.strftime("%d %b %Y, %H:%M")

        except (ValueError, TypeError):
            return str(value)

    # -----------------------------------------
    # SERVICE DEDUPLICATION
    # -----------------------------------------

    @staticmethod
    def record_order(service):

        try:
            scan_id = int(service.get("scan_id") or 0)
        except (ValueError, TypeError):
            scan_id = 0

        try:
            record_id = int(service.get("id") or 0)
        except (ValueError, TypeError):
            record_id = 0

        return scan_id, record_id

    def get_latest_unique_services(self, host_id):

        services = self.models.get_services(
            host_id=host_id
        )

        latest_services = {}

        for service in services:

            key = (
                service.get("port"),
                str(service.get("protocol") or "tcp").lower()
            )

            existing = latest_services.get(key)

            if (
                existing is None
                or self.record_order(service)
                > self.record_order(existing)
            ):
                latest_services[key] = service

        return sorted(
            latest_services.values(),
            key=lambda service: (
                int(service.get("port") or 0),
                str(service.get("protocol") or "")
            )
        )

    # -----------------------------------------
    # MAIN UI
    # -----------------------------------------

    def setup_ui(self):

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 15, 0, 20)
        main_layout.setSpacing(18)

        header = QHBoxLayout()
        title_area = QVBoxLayout()

        title = QLabel("Host Discovery")
        title.setObjectName("section_title")

        description = QLabel(
            "View discovered hosts and their network services."
        )
        description.setObjectName("description")

        title_area.addWidget(title)
        title_area.addWidget(description)

        self.refresh_button = QPushButton("Refresh Hosts")
        self.refresh_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )
        self.refresh_button.clicked.connect(self.load_hosts)

        header.addLayout(title_area)
        header.addStretch()
        header.addWidget(self.refresh_button)

        main_layout.addLayout(header)

        # Statistics
        stats_layout = QGridLayout()
        stats_layout.setSpacing(15)

        self.total_hosts_value = self.create_stat_card(
            stats_layout, 0, "Total Hosts"
        )

        self.online_hosts_value = self.create_stat_card(
            stats_layout, 1, "Online Hosts"
        )

        self.total_services_value = self.create_stat_card(
            stats_layout, 2, "Unique Services"
        )

        main_layout.addLayout(stats_layout)

        # Discovered hosts
        host_section = self.create_section(
            "Discovered Hosts"
        )

        self.host_table = QTableWidget()
        self.host_table.setColumnCount(5)

        self.host_table.setHorizontalHeaderLabels([
            "IP Address",
            "Hostname",
            "Status",
            "First Seen",
            "Last Seen",
        ])

        self.configure_table(self.host_table)

        self.host_table.itemSelectionChanged.connect(
            self.on_host_selected
        )

        host_section.layout().addWidget(self.host_table)
        main_layout.addWidget(host_section)

        # Host services
        service_section = self.create_section(
            "Host Services"
        )

        self.selected_host_label = QLabel(
            "Select a host to view its services."
        )
        self.selected_host_label.setObjectName("description")

        service_section.layout().addWidget(
            self.selected_host_label
        )

        self.service_table = QTableWidget()
        self.service_table.setColumnCount(6)

        self.service_table.setHorizontalHeaderLabels([
            "Port",
            "Protocol",
            "Service",
            "Product",
            "Version",
            "State",
        ])

        self.configure_table(self.service_table)

        service_section.layout().addWidget(
            self.service_table
        )

        main_layout.addWidget(service_section)

        self.status_label = QLabel("Ready")
        self.status_label.setObjectName("description")

        main_layout.addWidget(self.status_label)
        main_layout.addStretch()

        self.apply_styles()

    # -----------------------------------------
    # STATISTIC CARDS
    # -----------------------------------------

    def create_stat_card(self, layout, column, label):

        card = QFrame()
        card.setObjectName("stat_card")

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 15, 20, 15)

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
        layout.setContentsMargins(18, 15, 18, 18)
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

        table.setMinimumHeight(190)

    # -----------------------------------------
    # LOAD HOSTS
    # -----------------------------------------

    def load_hosts(self):

        self.refresh_button.setEnabled(False)

        try:
            hosts = self.models.get_hosts()

            total_hosts = len(hosts)

            online_hosts = sum(
                1 for host in hosts
                if str(host.get("status", "")).lower()
                in {"up", "online"}
            )

            # Count unique services, not historical records.
            unique_service_count = 0

            for host in hosts:
                services = self.get_latest_unique_services(
                    host["id"]
                )
                unique_service_count += len(services)

            self.total_hosts_value.setText(
                str(total_hosts)
            )

            self.online_hosts_value.setText(
                str(online_hosts)
            )

            self.total_services_value.setText(
                str(unique_service_count)
            )

            self.host_table.setRowCount(0)
            self.service_table.setRowCount(0)

            self.selected_host_id = None

            self.selected_host_label.setText(
                "Select a host to view its services."
            )

            for row, host in enumerate(hosts):

                self.host_table.insertRow(row)

                values = [
                    host.get("ip_address") or "Unknown",
                    host.get("hostname") or "Unknown",
                    host.get("status") or "Unknown",
                    self.format_timestamp(
                        host.get("first_seen")
                    ),
                    self.format_timestamp(
                        host.get("last_seen")
                    ),
                ]

                for column, value in enumerate(values):

                    item = QTableWidgetItem(str(value))

                    if column == 0:
                        item.setData(
                            Qt.ItemDataRole.UserRole,
                            host["id"]
                        )

                    self.host_table.setItem(
                        row, column, item
                    )

            if hosts:
                self.host_table.selectRow(0)

            self.status_label.setText(
                f"Loaded {total_hosts} discovered host(s). "
                f"{unique_service_count} unique service(s)."
            )

        except Exception as error:

            self.status_label.setText(
                f"Failed to load hosts: {error}"
            )

        finally:
            self.refresh_button.setEnabled(True)

    # -----------------------------------------
    # HOST SELECTION
    # -----------------------------------------

    def on_host_selected(self):

        selected_items = self.host_table.selectedItems()

        if not selected_items:
            return

        row = selected_items[0].row()

        ip_item = self.host_table.item(row, 0)

        if ip_item is None:
            return

        host_id = ip_item.data(
            Qt.ItemDataRole.UserRole
        )

        if host_id is None:
            return

        self.selected_host_id = host_id

        ip_address = ip_item.text()

        self.selected_host_label.setText(
            f"Unique services discovered on {ip_address}"
        )

        self.load_host_services(host_id)

    # -----------------------------------------
    # LOAD HOST SERVICES
    # -----------------------------------------

    def load_host_services(self, host_id):

        try:
            services = self.get_latest_unique_services(
                host_id
            )

            self.service_table.setRowCount(0)

            for row, service in enumerate(services):

                self.service_table.insertRow(row)

                values = [
                    service.get("port", "—"),
                    service.get("protocol") or "—",
                    service.get("service_name") or "Unknown",
                    service.get("product") or "Unknown",
                    service.get("version") or "Unknown",
                    service.get("state") or "Unknown",
                ]

                for column, value in enumerate(values):

                    item = QTableWidgetItem(str(value))

                    self.service_table.setItem(
                        row, column, item
                    )

            self.status_label.setText(
                f"Showing {len(services)} unique service(s) "
                f"for selected host."
            )

        except Exception as error:

            self.status_label.setText(
                f"Failed to load host services: {error}"
            )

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
                font-size: 28px;
                font-weight: bold;
            }

            #stat_label {
                color: #9AAAC0;
                font-size: 13px;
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

        """)
