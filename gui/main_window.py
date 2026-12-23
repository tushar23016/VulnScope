
from gui.pages.scanner import ScannerPage
from gui.pages.hosts import HostsPage
from gui.pages.dashboard import DashboardPage
from gui.pages.vulnerabilities import VulnerabilitiesPage
from gui.pages.reports import ReportsPage
from gui.pages.Scan_history import ScanHistoryPage
from gui.pages.settings import SettingsPage

from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QHBoxLayout,
    QVBoxLayout,
    QLabel,
    QPushButton,
    QFrame,
    QStackedWidget,
    QScrollArea,
)

from PySide6.QtCore import Qt


class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle(
            "VulnScope | Network Security Assessment"
        )

        self.setMinimumSize(1100, 700)
        self.resize(1350, 820)

        self.navigation_buttons = []

        self.page_names = [
            "Dashboard",
            "Scanner",
            "Hosts",
            "Vulnerabilities",
            "Scan History",
            "Reports",
            "Settings",
        ]

        self.setup_ui()
        self.apply_styles()
        self.change_page(0)

    # ==================================================
    # MAIN UI
    # ==================================================

    def setup_ui(self):

        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QHBoxLayout(central)

        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        self.create_sidebar(main_layout)
        self.create_content_area(main_layout)

    # ==================================================
    # SIDEBAR
    # ==================================================

    def create_sidebar(self, parent_layout):

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(240)

        layout = QVBoxLayout(sidebar)

        layout.setContentsMargins(
            20, 25, 20, 20
        )

        layout.setSpacing(12)

        logo = QLabel("VulnScope")
        logo.setObjectName("logo")

        subtitle = QLabel("NETWORK SECURITY")
        subtitle.setObjectName("sidebar_subtitle")

        layout.addWidget(logo)
        layout.addWidget(subtitle)

        layout.addSpacing(30)

        for index, name in enumerate(self.page_names):

            button = QPushButton(name)

            button.setObjectName("nav_button")

            button.setCursor(
                Qt.CursorShape.PointingHandCursor
            )

            button.clicked.connect(
                lambda checked=False, i=index:
                self.change_page(i)
            )

            layout.addWidget(button)

            self.navigation_buttons.append(button)

        layout.addStretch()

        version = QLabel("VulnScope Desktop v1.0")
        version.setObjectName("version_label")

        layout.addWidget(version)

        parent_layout.addWidget(sidebar)

    # ==================================================
    # CONTENT AREA
    # ==================================================

    def create_content_area(self, parent_layout):

        content = QWidget()
        content.setObjectName("content_area")

        layout = QVBoxLayout(content)

        layout.setContentsMargins(
            35, 25, 35, 20
        )

        layout.setSpacing(20)

        # Header
        header = QHBoxLayout()

        self.page_title = QLabel("Dashboard")
        self.page_title.setObjectName("page_title")

        self.status_label = QLabel("● System Ready")
        self.status_label.setObjectName("status_label")

        header.addWidget(self.page_title)
        header.addStretch()
        header.addWidget(self.status_label)

        layout.addLayout(header)

        # Page container
        self.pages = QStackedWidget()
        self.pages.setObjectName("page_container")

        for name in self.page_names:

            if name == "Dashboard":
                page = DashboardPage()

            elif name == "Scanner":
                page = ScannerPage()

            elif name == "Hosts":
                page = HostsPage()

            elif name == "Vulnerabilities":
                page = VulnerabilitiesPage()

            elif name == "Reports":
                page = ReportsPage()

            elif name == "Scan History":
                page = ScanHistoryPage()

            elif name == "Settings":
                page = SettingsPage()

            else:
                page = self.create_placeholder_page(name)

            self.pages.addWidget(page)

        # Scroll area
        self.scroll_area = QScrollArea()

        self.scroll_area.setObjectName("content_scroll_area")

        self.scroll_area.setWidgetResizable(True)

        self.scroll_area.setFrameShape(
            QFrame.Shape.NoFrame
        )

        self.scroll_area.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )

        self.scroll_area.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )

        self.scroll_area.setWidget(self.pages)

        layout.addWidget(self.scroll_area, 1)

        parent_layout.addWidget(content, 1)

    # ==================================================
    # PLACEHOLDER PAGES
    # ==================================================

    def create_placeholder_page(self, name):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setContentsMargins(
            0, 15, 0, 0
        )

        layout.setSpacing(15)

        title = QLabel(name)
        title.setObjectName("section_title")

        descriptions = {
            "Dashboard":
                "Monitor your network security assessment activity.",

            "Scanner":
                "Configure and execute authorized Nmap scans.",

            "Hosts":
                "View discovered hosts and their network information.",

            "Vulnerabilities":
                "Review potential CVE matches and risk assessments.",

            "Scan History":
                "Review previously completed network scans.",

            "Reports":
                "Generate and manage PDF and CSV reports.",

            "Settings":
                "Configure application preferences and Nmap settings.",
        }

        description = QLabel(descriptions[name])
        description.setObjectName("description")
        description.setWordWrap(True)

        coming_soon = QLabel(
            "Module initialization pending"
        )

        coming_soon.setObjectName("coming_soon")

        layout.addWidget(title)
        layout.addWidget(description)

        layout.addSpacing(25)

        layout.addWidget(coming_soon)

        layout.addStretch()

        return page

    # ==================================================
    # PAGE NAVIGATION
    # ==================================================

    def change_page(self, index):

        if index < 0 or index >= self.pages.count():
            return

        self.pages.setCurrentIndex(index)

        self.page_title.setText(
            self.page_names[index]
        )

        # Reset scroll position when changing pages.
        self.scroll_area.verticalScrollBar().setValue(0)

        for i, button in enumerate(self.navigation_buttons):

            button.setProperty(
                "active",
                i == index
            )

            button.style().unpolish(button)
            button.style().polish(button)

    # ==================================================
    # APPLICATION STYLES
    # ==================================================

    def apply_styles(self):

        self.setStyleSheet("""

            QMainWindow {
                background-color: #070D19;
            }

            #sidebar {
                background-color: #09111E;
                border-right: 1px solid #1D2A3D;
            }

            #logo {
                color: #FFFFFF;
                font-size: 27px;
                font-weight: bold;
            }

            #sidebar_subtitle {
                color: #71839D;
                font-size: 9px;
            }

            #nav_button {
                background-color: transparent;
                color: #9AAAC0;
                text-align: left;
                padding: 13px;
                border: none;
                border-radius: 7px;
                font-size: 13px;
            }

            #nav_button:hover {
                background-color: #16263A;
                color: #FFFFFF;
            }

            #nav_button[active="true"] {
                background-color: #17352F;
                color: #39D98A;
                font-weight: bold;
                border-left: 3px solid #39D98A;
            }

            #content_area, #page_container {
                background-color: #070D19;
            }

            #content_scroll_area {
                background-color: #070D19;
                border: none;
            }

            QScrollBar:vertical {
                background-color: #09111E;
                width: 9px;
                margin: 0px;
                border: none;
            }

            QScrollBar::handle:vertical {
                background-color: #344A63;
                min-height: 35px;
                border-radius: 4px;
            }

            QScrollBar::handle:vertical:hover {
                background-color: #39D98A;
            }

            QScrollBar::add-line:vertical,
            QScrollBar::sub-line:vertical {
                height: 0px;
            }

            QScrollBar:horizontal {
                background-color: #09111E;
                height: 9px;
                border: none;
            }

            QScrollBar::handle:horizontal {
                background-color: #344A63;
                min-width: 35px;
                border-radius: 4px;
            }

            #page_title {
                color: #FFFFFF;
                font-size: 23px;
                font-weight: bold;
            }

            #status_label {
                color: #39D98A;
                font-size: 12px;
            }

            #section_title {
                color: #FFFFFF;
                font-size: 21px;
                font-weight: bold;
            }

            #description {
                color: #8191A8;
                font-size: 13px;
            }

            #coming_soon {
                color: #39D98A;
                font-size: 13px;
            }

            #version_label {
                color: #56667D;
                font-size: 10px;
            }

            

            /* SETTINGS PAGE */

            #settings_card {
                background-color: #101B2D;
                border: 1px solid #1D2A3D;
                border-radius: 10px;
            }

            #settings_heading {
                color: #FFFFFF;
                font-size: 16px;
                font-weight: bold;
            }

            #settings_label {
                color: #9AAAC0;
                font-size: 12px;
            }

            #settings_value {
                color: #FFFFFF;
                font-size: 12px;
            }

            #settings_input {
                background-color: #09111E;
                color: #FFFFFF;
                border: 1px solid #26364B;
                border-radius: 6px;
                padding: 8px;
            }

            #settings_input:focus {
                border: 1px solid #39D98A;
            }

            #settings_status {
                color: #8191A8;
                font-size: 12px;
            }

            #secondary_button {
                background-color: #192A40;
                color: #FFFFFF;
                border: 1px solid #2A3C54;
                border-radius: 6px;
                padding: 9px 14px;
            }

            #secondary_button:hover {
                background-color: #263B54;
            }

            #primary_button {
                background-color: #173D32;
                color: #39D98A;
                border: 1px solid #39D98A;
                border-radius: 6px;
                padding: 9px 18px;
                font-weight: bold;
            }

            #primary_button:hover {
                background-color: #20513F;
            }

        """)

