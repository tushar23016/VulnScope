
import sys

from PySide6.QtWidgets import QApplication

from core.services.settings_manager import SettingsManager
from gui.main_window import MainWindow


def main():
    SettingsManager.load_settings()

    app = QApplication(sys.argv)
    app.setApplicationName("VulnScope")

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
