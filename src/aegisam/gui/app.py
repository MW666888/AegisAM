from __future__ import annotations

import sys
from pathlib import Path


def main(argv: list[str] | None = None, home: Path | None = None) -> int:
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        raise SystemExit("PySide6 is required for the desktop interface") from exc

    from aegisam.gui.main_window import MainWindow

    application = QApplication(argv or sys.argv)
    application.setApplicationName("AegisAM")
    application.setOrganizationName("MaoWei")
    window = MainWindow(home=home)
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())

