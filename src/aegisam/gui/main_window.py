from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from threading import Event

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QCloseEvent, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from aegisam.config import Settings
from aegisam.models import Classification, ScanResult
from aegisam.pipeline import DetectionPipeline
from aegisam.quarantine import QuarantineManager
from aegisam.scanner import ScanService, full_scan_targets, quick_scan_targets
from aegisam.storage import Database
from aegisam.updates import RuleUpdateManager


class ScanWorker(QThread):
    progress = Signal(int, int, str)
    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(self, scanner: ScanService, targets: list[Path]) -> None:
        super().__init__()
        self.scanner = scanner
        self.targets = targets
        self.cancel_event = Event()
        self.pause_event = Event()

    def run(self) -> None:
        try:
            for result in self.scanner.scan_targets(
                self.targets,
                cancel=self.cancel_event,
                pause=self.pause_event,
                progress=lambda current, total, path: self.progress.emit(
                    current, total, str(path)
                ),
            ):
                self.result_ready.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))

    def cancel(self) -> None:
        self.cancel_event.set()

    def toggle_pause(self) -> bool:
        if self.pause_event.is_set():
            self.pause_event.clear()
            return False
        self.pause_event.set()
        return True


class MainWindow(QMainWindow):
    def __init__(self, home: Path | None = None) -> None:
        super().__init__()
        self.settings = Settings.load(home)
        self.database = Database(self.settings.database_path)
        self.pipeline = DetectionPipeline(self.settings, self.database)
        self.scanner = ScanService(self.settings, self.pipeline)
        self.quarantine_manager = QuarantineManager(self.settings, self.database)
        self.update_manager = RuleUpdateManager(self.settings)
        self.worker: ScanWorker | None = None
        self.scan_results: list[ScanResult] = []
        self.health_badges: list[QLabel] = []
        self.scan_issues: dict[str, str] = {}
        self.sidebar_buttons: list[QPushButton] = []

        self.setWindowTitle("AegisAM - Anti Malware Console")
        self.resize(1220, 780)
        self.setMinimumSize(1020, 680)
        self._apply_theme()
        self.tabs = QTabWidget()
        self.tabs.tabBar().hide()
        self._build_dashboard()
        self._build_scan()
        self._build_quarantine()
        self._build_history()
        self._build_rules()
        self._build_settings()

        root = QWidget()
        root.setObjectName("AppRoot")
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(22, 22, 22, 22)
        root_layout.setSpacing(0)
        shell = QFrame()
        shell.setObjectName("AppShell")
        shell_layout = QHBoxLayout(shell)
        shell_layout.setContentsMargins(0, 0, 0, 0)
        shell_layout.setSpacing(0)
        shell_layout.addWidget(self._build_sidebar())
        shell_layout.addWidget(self.tabs, 1)
        root_layout.addWidget(shell)
        self.setCentralWidget(root)
        self._set_page(0)
        self.refresh_all()

    def _apply_theme(self) -> None:
        self.setStyleSheet(
            """
            QMainWindow, QWidget#AppRoot {
                background: #edf2f6;
                color: #202b38;
                font-family: "Segoe UI";
                font-size: 13px;
            }
            QFrame#AppShell {
                background: #ffffff;
                border: 1px solid #cfd8e2;
                border-radius: 12px;
            }
            QFrame#Sidebar {
                background: #173b65;
                border: none;
                border-top-left-radius: 11px;
                border-bottom-left-radius: 11px;
            }
            QLabel#Brand {
                color: #ffffff;
                font-size: 21px;
                font-weight: 700;
            }
            QLabel#BrandSub {
                color: #afc4da;
                font-size: 11px;
            }
            QPushButton[nav="true"] {
                color: #dce8f4;
                background: transparent;
                border: none;
                border-radius: 6px;
                min-height: 38px;
                padding: 0 16px;
                text-align: left;
                font-weight: 500;
            }
            QPushButton[nav="true"]:hover { background: #244d77; }
            QPushButton[nav="true"]:checked {
                color: #ffffff;
                background: #2f7fbe;
                font-weight: 650;
            }
            QTabWidget::pane { border: none; background: #ffffff; }
            QLabel#PageTitle { font-size: 24px; font-weight: 700; color: #202a37; }
            QLabel#PageSubtitle { color: #8897a8; font-size: 12px; }
            QLabel#SectionTitle { font-size: 16px; font-weight: 650; color: #26313e; }
            QLabel#MutedText { color: #8a98a8; font-size: 11px; }
            QLabel#ProtectionBadge {
                color: #ffffff;
                background: #2d8a3b;
                border-radius: 6px;
                padding: 9px 24px;
                font-size: 11px;
                font-weight: 700;
            }
            QFrame[panel="true"], QFrame[metric="true"] {
                background: #ffffff;
                border: 1px solid #d6dde5;
                border-radius: 8px;
            }
            QLabel[metricLabel="true"] { color: #8a98a8; font-size: 11px; }
            QLabel[metricValue="true"] { color: #202a37; font-size: 20px; font-weight: 700; }
            QLabel[metricHint="blue"] { color: #2e7fc1; font-size: 11px; }
            QLabel[metricHint="amber"] { color: #c37a14; font-size: 11px; }
            QRadioButton[scanCard="true"] {
                color: #24415f;
                background: #ffffff;
                border: 1px solid #2e82c7;
                border-radius: 7px;
                padding: 12px 14px;
                spacing: 0;
                font-weight: 650;
            }
            QRadioButton[scanCard="true"]::indicator { width: 0; height: 0; }
            QRadioButton[scanCard="true"]:checked {
                background: #eaf3fb;
                border: 2px solid #2e82c7;
            }
            QPushButton {
                color: #ffffff;
                background: #2f7fbe;
                border: none;
                border-radius: 6px;
                min-height: 34px;
                padding: 0 15px;
                font-weight: 600;
            }
            QPushButton:hover { background: #276da5; }
            QPushButton:disabled { background: #aebac5; color: #eef2f5; }
            QPushButton[secondary="true"] {
                color: #35516e;
                background: #f4f7fa;
                border: 1px solid #ccd6df;
            }
            QPushButton[danger="true"] { background: #bb4a4a; }
            QLineEdit, QComboBox, QTextEdit {
                color: #26313e;
                background: #ffffff;
                border: 1px solid #cbd5df;
                border-radius: 6px;
                min-height: 34px;
                padding: 0 10px;
                selection-background-color: #2f7fbe;
            }
            QTextEdit { padding: 8px; }
            QProgressBar {
                background: #e9eef3;
                border: none;
                border-radius: 4px;
                min-height: 8px;
                max-height: 8px;
            }
            QProgressBar::chunk { background: #2f7fbe; border-radius: 4px; }
            QTableWidget {
                color: #354252;
                background: #ffffff;
                alternate-background-color: #f8fafc;
                border: 1px solid #d9e0e7;
                border-radius: 6px;
                gridline-color: #e4e9ee;
                selection-background-color: #dcecf8;
                selection-color: #1e3042;
            }
            QHeaderView::section {
                color: #264667;
                background: #dce7f1;
                border: none;
                border-right: 1px solid #d0dce7;
                padding: 9px 8px;
                font-size: 11px;
                font-weight: 700;
            }
            """
        )

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(190)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(20, 26, 20, 24)
        layout.setSpacing(8)
        brand = QLabel("AegisAM")
        brand.setObjectName("Brand")
        subtitle = QLabel("Anti Malware Console")
        subtitle.setObjectName("BrandSub")
        layout.addWidget(brand)
        layout.addWidget(subtitle)
        layout.addSpacing(26)
        for index, name in enumerate(
            ["Dashboard", "Scan", "Quarantine", "History", "Rules", "Settings"]
        ):
            button = QPushButton(name)
            button.setProperty("nav", True)
            button.setCheckable(True)
            button.clicked.connect(lambda checked=False, page=index: self._set_page(page))
            self.sidebar_buttons.append(button)
            layout.addWidget(button)
        layout.addStretch()
        version = QLabel("Local protection\nRule " + self.settings.rule_version())
        version.setObjectName("BrandSub")
        layout.addWidget(version)
        return sidebar

    def _set_page(self, index: int) -> None:
        self.tabs.setCurrentIndex(index)
        for button_index, button in enumerate(self.sidebar_buttons):
            button.setChecked(button_index == index)

    def _page_header(
        self, title_text: str, subtitle_text: str, show_health: bool = False
    ) -> QHBoxLayout:
        header = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(2)
        title = QLabel(title_text)
        title.setObjectName("PageTitle")
        subtitle = QLabel(subtitle_text)
        subtitle.setObjectName("PageSubtitle")
        titles.addWidget(title)
        titles.addWidget(subtitle)
        header.addLayout(titles)
        header.addStretch()
        if show_health:
            status_label = QLabel()
            self.health_badges.append(status_label)
            status_label.setObjectName("ProtectionBadge")
            status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            header.addWidget(status_label)
        return header

    @staticmethod
    def _panel() -> QFrame:
        panel = QFrame()
        panel.setProperty("panel", True)
        return panel

    def _build_dashboard(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 25, 30, 28)
        layout.setSpacing(20)
        layout.addLayout(
            self._page_header(
                "Security Dashboard",
                "Local protection status and recent scan activity",
                show_health=True,
            )
        )

        metrics = QHBoxLayout()
        metrics.setSpacing(18)
        last_card, self.last_scan_value, self.last_scan_hint = self._metric_card(
            "Last scan", "No threats found", "#2e82c7", "blue"
        )
        scanned_card, self.files_scanned_value, self.files_scanned_hint = self._metric_card(
            "Files scanned", "Scan history", "#173b65", "blue"
        )
        quarantine_card, self.quarantine_value, self.quarantine_hint = self._metric_card(
            "Quarantine", "Review required", "#ce861c", "amber"
        )
        metrics.addWidget(last_card, 1)
        metrics.addWidget(scanned_card, 1)
        metrics.addWidget(quarantine_card, 1)
        layout.addLayout(metrics)

        lower = QHBoxLayout()
        lower.setSpacing(22)
        lower.addWidget(self._build_dashboard_scan_panel(), 1)
        lower.addWidget(self._build_recent_findings_panel(), 1)
        layout.addLayout(lower, 1)
        self.tabs.addTab(page, "Dashboard")

    def _metric_card(
        self, label_text: str, hint_text: str, accent_color: str, hint_color: str
    ) -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame()
        card.setProperty("metric", True)
        card.setMinimumHeight(92)
        layout = QHBoxLayout(card)
        layout.setContentsMargins(0, 0, 16, 0)
        layout.setSpacing(12)
        accent = QFrame()
        accent.setFixedWidth(6)
        accent.setStyleSheet(
            f"background: {accent_color}; border: none; "
            "border-top-left-radius: 7px; border-bottom-left-radius: 7px;"
        )
        layout.addWidget(accent)
        content = QVBoxLayout()
        content.setContentsMargins(0, 12, 0, 12)
        content.setSpacing(3)
        label = QLabel(label_text)
        label.setProperty("metricLabel", True)
        value = QLabel("-")
        value.setProperty("metricValue", True)
        hint = QLabel(hint_text)
        hint.setProperty("metricHint", hint_color)
        content.addWidget(label)
        content.addWidget(value)
        content.addWidget(hint)
        layout.addLayout(content, 1)
        return card, value, hint

    def _build_dashboard_scan_panel(self) -> QFrame:
        panel = self._panel()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)
        title = QLabel("Start a scan")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)
        self.dashboard_scan_group = QButtonGroup(self)
        options = [
            ("Quick scan", "Running processes and common persistence locations"),
            ("Full scan", "All accessible local files and connected volumes"),
            ("Custom scan", "Select one folder or file"),
        ]
        for index, (name, description) in enumerate(options):
            option = QRadioButton(f"{name}\n{description}")
            option.setProperty("scanCard", True)
            option.setMinimumHeight(58)
            self.dashboard_scan_group.addButton(option, index)
            layout.addWidget(option)
            if index == 0:
                option.setChecked(True)
            if index == 2:
                option.toggled.connect(self._toggle_dashboard_custom)
        self.dashboard_custom_row = QWidget()
        custom_layout = QHBoxLayout(self.dashboard_custom_row)
        custom_layout.setContentsMargins(0, 0, 0, 0)
        self.dashboard_custom_path = QLineEdit()
        self.dashboard_custom_path.setPlaceholderText("File or directory")
        choose_file = QPushButton("File")
        choose_file.setProperty("secondary", True)
        choose_folder = QPushButton("Folder")
        choose_folder.setProperty("secondary", True)
        choose_file.clicked.connect(self.choose_dashboard_file)
        choose_folder.clicked.connect(self.choose_dashboard_directory)
        custom_layout.addWidget(self.dashboard_custom_path, 1)
        custom_layout.addWidget(choose_file)
        custom_layout.addWidget(choose_folder)
        self.dashboard_custom_row.setVisible(False)
        layout.addWidget(self.dashboard_custom_row)
        layout.addStretch()
        actions = QHBoxLayout()
        actions.addStretch()
        start = QPushButton("Start selected scan")
        start.clicked.connect(self.start_dashboard_scan)
        actions.addWidget(start)
        layout.addLayout(actions)
        return panel

    def _build_recent_findings_panel(self) -> QFrame:
        panel = self._panel()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(20, 18, 20, 18)
        title = QLabel("Recent findings")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)
        self.dashboard_findings_table = QTableWidget(0, 4)
        self.dashboard_findings_table.setHorizontalHeaderLabels(
            ["Time", "Object", "Risk", "Action"]
        )
        self.dashboard_findings_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.dashboard_findings_table.setSelectionMode(
            QAbstractItemView.SelectionMode.NoSelection
        )
        self.dashboard_findings_table.setShowGrid(False)
        self.dashboard_findings_table.verticalHeader().setVisible(False)
        header = self.dashboard_findings_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.dashboard_findings_table, 1)
        note = QLabel(
            "Evidence shown for every finding\nRestore and delete require confirmation"
        )
        note.setObjectName("MutedText")
        layout.addWidget(note)
        return panel

    def _build_scan(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 25, 30, 28)
        layout.setSpacing(16)
        layout.addLayout(
            self._page_header(
                "Scan",
                "Choose a scope, monitor progress, and review explainable evidence",
                show_health=True,
            )
        )
        controls = QHBoxLayout()
        self.scan_path = QLineEdit()
        self.scan_path.setPlaceholderText("Select a file or directory")
        browse_file = QPushButton("File")
        browse_dir = QPushButton("Directory")
        self.scan_mode = QComboBox()
        self.scan_mode.addItems(["Custom", "Quick", "Full"])
        self.start_button = QPushButton("Start scan")
        self.pause_button = QPushButton("Pause")
        self.cancel_button = QPushButton("Cancel")
        self.pause_button.setEnabled(False)
        self.cancel_button.setEnabled(False)
        browse_file.clicked.connect(self.choose_file)
        browse_dir.clicked.connect(self.choose_directory)
        self.start_button.clicked.connect(self.start_custom_scan)
        self.pause_button.clicked.connect(self.toggle_pause)
        self.cancel_button.clicked.connect(self.cancel_scan)
        controls.addWidget(self.scan_path, 1)
        controls.addWidget(browse_file)
        controls.addWidget(browse_dir)
        controls.addWidget(self.scan_mode)
        controls.addWidget(self.start_button)
        controls.addWidget(self.pause_button)
        controls.addWidget(self.cancel_button)
        self.scan_progress = QProgressBar()
        self.scan_status = QLabel("Ready")
        self.results_table = QTableWidget(0, 5)
        self.results_table.setHorizontalHeaderLabels(
            ["Classification", "Score", "Path", "Evidence", "Action"]
        )
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        quarantine = QPushButton("Quarantine selected")
        quarantine.clicked.connect(self.quarantine_selected)
        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.results_table.itemSelectionChanged.connect(self.show_result_details)
        layout.addLayout(controls)
        layout.addWidget(self.scan_progress)
        layout.addWidget(self.scan_status)
        layout.addWidget(self.results_table, 2)
        layout.addWidget(quarantine)
        layout.addWidget(self.details, 1)
        self.tabs.addTab(page, "Scan")

    def _build_history(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 25, 30, 28)
        layout.addLayout(
            self._page_header(
                "History",
                "Review recent scan activity and recorded classifications",
            )
        )
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh_history)
        self.history_table = QTableWidget(0, 5)
        self.history_table.setHorizontalHeaderLabels(
            ["Time", "Classification", "Score", "SHA-256", "Path"]
        )
        self.history_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.history_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(refresh)
        layout.addWidget(self.history_table)
        self.tabs.addTab(page, "History")

    def _build_quarantine(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 25, 30, 28)
        layout.addLayout(
            self._page_header(
                "Quarantine",
                "Review isolated files and choose a reversible recovery action",
            )
        )
        actions = QHBoxLayout()
        refresh = QPushButton("Refresh")
        restore = QPushButton("Restore")
        delete = QPushButton("Permanently delete")
        refresh.clicked.connect(self.refresh_quarantine)
        restore.clicked.connect(self.restore_selected)
        delete.clicked.connect(self.delete_selected)
        actions.addWidget(refresh)
        actions.addWidget(restore)
        actions.addWidget(delete)
        actions.addStretch()
        self.quarantine_table = QTableWidget(0, 6)
        self.quarantine_table.setHorizontalHeaderLabels(
            ["ID", "Time", "Classification", "Score", "Original path", "Reason"]
        )
        self.quarantine_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.quarantine_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.quarantine_table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch
        )
        self.quarantine_table.horizontalHeader().setSectionResizeMode(
            5, QHeaderView.ResizeMode.Stretch
        )
        layout.addLayout(actions)
        layout.addWidget(self.quarantine_table)
        self.tabs.addTab(page, "Quarantine")

    def _build_rules(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 25, 30, 28)
        layout.setSpacing(16)
        layout.addLayout(
            self._page_header(
                "Rules",
                "Manage the active signed YARA rule bundle and update trust",
            )
        )
        panel = self._panel()
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(20, 18, 20, 18)
        title = QLabel("Active rule bundle")
        title.setObjectName("SectionTitle")
        self.rules_version_label = QLabel()
        self.rules_version_label.setProperty("metricValue", True)
        description = QLabel(
            "Rule packages must pass Ed25519 signature verification, manifest hash "
            "checks, path validation, and anti-rollback policy before activation."
        )
        description.setWordWrap(True)
        description.setObjectName("MutedText")
        install = QPushButton("Install signed rule bundle")
        install.clicked.connect(self.install_rule_bundle)
        panel_layout.addWidget(title)
        panel_layout.addWidget(self.rules_version_label)
        panel_layout.addWidget(description)
        panel_layout.addWidget(install, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(panel)
        layout.addStretch()
        self.tabs.addTab(page, "Rules")

    def _build_settings(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 25, 30, 28)
        layout.addLayout(
            self._page_header(
                "Settings",
                "Review local storage, rule version, and runtime configuration",
            )
        )
        form = QFormLayout()
        self.settings_home = QLineEdit(str(self.settings.home))
        self.settings_home.setReadOnly(True)
        self.settings_rules = QLineEdit()
        self.settings_rules.setReadOnly(True)
        form.addRow("Data directory", self.settings_home)
        form.addRow("Rule version", self.settings_rules)
        install = QPushButton("Install signed rule bundle")
        install.clicked.connect(self.install_rule_bundle)
        layout.addLayout(form)
        layout.addWidget(install)
        layout.addStretch()
        self.tabs.addTab(page, "Settings")

    def choose_file(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(self, "Select file to scan")
        if selected:
            self.scan_path.setText(selected)
            self.scan_mode.setCurrentText("Custom")

    def choose_directory(self) -> None:
        selected = QFileDialog.getExistingDirectory(self, "Select directory to scan")
        if selected:
            self.scan_path.setText(selected)
            self.scan_mode.setCurrentText("Custom")

    def _toggle_dashboard_custom(self, checked: bool) -> None:
        self.dashboard_custom_row.setVisible(checked)

    def choose_dashboard_file(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(self, "Select file to scan")
        if selected:
            self.dashboard_custom_path.setText(selected)

    def choose_dashboard_directory(self) -> None:
        selected = QFileDialog.getExistingDirectory(self, "Select directory to scan")
        if selected:
            self.dashboard_custom_path.setText(selected)

    def start_dashboard_scan(self) -> None:
        mode = self.dashboard_scan_group.checkedId()
        if mode == 0:
            self.scan_mode.setCurrentText("Quick")
            targets = quick_scan_targets()
        elif mode == 1:
            self.scan_mode.setCurrentText("Full")
            targets = full_scan_targets()
        else:
            value = self.dashboard_custom_path.text().strip()
            if not value:
                QMessageBox.warning(
                    self, "Target required", "Select a custom file or directory."
                )
                return
            self.scan_mode.setCurrentText("Custom")
            self.scan_path.setText(value)
            targets = [Path(value)]
        self._set_page(1)
        self._start_scan(targets)

    def start_quick_scan(self) -> None:
        self.scan_mode.setCurrentText("Quick")
        self._set_page(1)
        self._start_scan(quick_scan_targets())

    def start_custom_scan(self) -> None:
        if self.scan_mode.currentText() == "Quick":
            targets = quick_scan_targets()
        elif self.scan_mode.currentText() == "Full":
            targets = full_scan_targets()
        else:
            value = self.scan_path.text().strip()
            if not value:
                QMessageBox.warning(self, "Target required", "Select a file or directory.")
                return
            targets = [Path(value)]
        self._start_scan(targets)

    def _start_scan(self, targets: list[Path]) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        if not targets:
            QMessageBox.warning(self, "No targets", "No valid scan targets were found.")
            return
        self.scan_results.clear()
        self.scan_issues.clear()
        self.refresh_health()
        self.results_table.setRowCount(0)
        self.details.clear()
        self.start_button.setEnabled(False)
        self.pause_button.setEnabled(True)
        self.pause_button.setText("Pause")
        self.cancel_button.setEnabled(True)
        self.scan_progress.setRange(0, 1)
        self.scan_progress.setValue(0)
        self.worker = ScanWorker(self.scanner, targets)
        self.worker.progress.connect(self.on_progress)
        self.worker.result_ready.connect(self.on_result)
        self.worker.failed.connect(lambda text: QMessageBox.critical(self, "Scan error", text))
        self.worker.finished.connect(self.on_scan_finished)
        self.worker.start()

    def cancel_scan(self) -> None:
        if self.worker is not None:
            self.worker.cancel()
            self.pause_button.setEnabled(False)
            self.cancel_button.setEnabled(False)
            self.scan_status.setText("Cancelling...")

    def toggle_pause(self) -> None:
        if self.worker is None:
            return
        paused = self.worker.toggle_pause()
        self.pause_button.setText("Resume" if paused else "Pause")
        self.scan_status.setText("Paused" if paused else "Resuming")

    def on_progress(self, current: int, total: int, path: str) -> None:
        if total > 0:
            self.scan_progress.setRange(0, total)
            self.scan_progress.setValue(current)
        else:
            self.scan_progress.setRange(0, 0)
        self.scan_status.setText(path)

    def on_result(self, result: ScanResult) -> None:
        self.scan_results.append(result)
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        issues = result.engine_errors
        if result.error:
            issues["file"] = result.error
        if issues:
            self.scan_issues.update(issues)
            self.refresh_health()
        evidence = [f"{name}: {message}" for name, message in issues.items()]
        evidence.extend(reason for finding in result.findings for reason in finding.reasons)
        values = [
            result.classification.value,
            str(result.score),
            str(result.path),
            "; ".join(evidence) or "No suspicious evidence",
            "Allow" if result.classification == Classification.CLEAN else "Review",
        ]
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            if result.classification == Classification.MALICIOUS:
                item.setBackground(QColor("#ffcccc"))
            elif result.classification == Classification.PROBABLE_MALICIOUS:
                item.setBackground(QColor("#ffe1bd"))
            elif result.classification == Classification.SUSPICIOUS:
                item.setBackground(QColor("#fff4bd"))
            elif result.classification in {Classification.INCOMPLETE, Classification.ERROR}:
                item.setBackground(QColor("#ffe1bd"))
            self.results_table.setItem(row, column, item)

    def on_scan_finished(self) -> None:
        was_cancelled = self.worker is not None and self.worker.cancel_event.is_set()
        self.start_button.setEnabled(True)
        self.pause_button.setEnabled(False)
        self.pause_button.setText("Pause")
        self.cancel_button.setEnabled(False)
        self.scan_progress.setRange(0, 1)
        self.scan_progress.setValue(0 if was_cancelled else 1)
        self.scan_status.setText(
            f"Cancelled after {len(self.scan_results)} files"
            if was_cancelled
            else f"Finished: {len(self.scan_results)} files"
        )
        self.worker = None
        self.refresh_all()

    def show_result_details(self) -> None:
        row = self.results_table.currentRow()
        if 0 <= row < len(self.scan_results):
            self.details.setPlainText(
                json.dumps(self.scan_results[row].to_dict(), ensure_ascii=False, indent=2)
            )

    def quarantine_selected(self) -> None:
        row = self.results_table.currentRow()
        if not (0 <= row < len(self.scan_results)):
            return
        result = self.scan_results[row]
        if not result.path.exists():
            QMessageBox.warning(self, "Unavailable", "The file no longer exists.")
            return
        answer = QMessageBox.question(
            self,
            "Quarantine file",
            f"Move this file to reversible quarantine?\n\n{result.path}",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            record = self.quarantine_manager.quarantine(result.path, result)
            QMessageBox.information(self, "Quarantined", f"Item ID: {record['id']}")
            self.refresh_all()
        except Exception as exc:
            QMessageBox.critical(self, "Quarantine failed", str(exc))

    def refresh_health(self) -> None:
        issues = dict(self.scan_issues)
        if self.pipeline.yara.compile_error:
            issues["yara"] = self.pipeline.yara.compile_error
        for badge in self.health_badges:
            badge.setText("Check: " + ", ".join(issues).upper() if issues else "YARA ready")
            badge.setToolTip("\n".join(f"{k}: {v}" for k, v in issues.items()))
            badge.setStyleSheet("background: #ffe1bd; color: #803700;" if issues else "")

    def refresh_all(self) -> None:
        self.refresh_health()
        self.refresh_dashboard()
        self.refresh_history()
        self.refresh_quarantine()
        version = self.settings.rule_version()
        self.settings_rules.setText(version)
        self.rules_version_label.setText(version)

    def refresh_dashboard(self) -> None:
        scans = self.database.list_scans(1000)
        quarantine = self.database.list_quarantine()
        latest = scans[0] if scans else None
        if latest is None:
            self.last_scan_value.setText("Never")
            self.last_scan_hint.setText("Run your first scan")
        else:
            scanned_at = str(latest["scanned_at"])
            try:
                display_time = datetime.fromisoformat(scanned_at).strftime("%b %d  %H:%M")
            except ValueError:
                display_time = scanned_at[:16]
            self.last_scan_value.setText(display_time)
            self.last_scan_hint.setText(
                {
                    "clean": "No threats found",
                    "suspicious": "Suspicious file",
                    "incomplete": "Scan incomplete",
                    "error": "Scan failed",
                }.get(str(latest["classification"]), "Threat detected")
            )
        self.files_scanned_value.setText(f"{len(scans):,}")
        self.files_scanned_hint.setText(
            "Scan history" if scans else "No completed scans"
        )
        self.quarantine_value.setText(f"{len(quarantine)} items")
        self.quarantine_hint.setText(
            "Review required" if quarantine else "No isolated files"
        )
        self._refresh_recent_findings(scans[:5])

    def _refresh_recent_findings(self, rows: list[dict[str, object]]) -> None:
        self.dashboard_findings_table.setRowCount(len(rows))
        risk_labels = {
            "malicious": ("High", "#c84646"),
            "probable_malicious": ("High", "#c84646"),
            "suspicious": ("Medium", "#bd7816"),
            "clean": ("Low", "#2d8a3b"),
            "error": ("Error", "#7a8794"),
            "incomplete": ("Incomplete", "#bd7816"),
        }
        for row_index, row in enumerate(rows):
            raw_time = str(row["scanned_at"])
            try:
                time_text = datetime.fromisoformat(raw_time).strftime("%H:%M")
            except ValueError:
                time_text = raw_time[:16]
            classification = str(row["classification"])
            risk, color = risk_labels.get(classification, ("Unknown", "#7a8794"))
            action = "Review" if classification != "clean" else "Allowed"
            values = [time_text, Path(str(row["path"])).name, risk, action]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 2:
                    item.setForeground(QColor(color))
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.dashboard_findings_table.setItem(row_index, column, item)

    def refresh_history(self) -> None:
        rows = self.database.list_scans(250)
        self.history_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            values = [
                row["scanned_at"],
                row["classification"],
                str(row["score"]),
                row["sha256"],
                row["path"],
            ]
            for column, value in enumerate(values):
                self.history_table.setItem(row_index, column, QTableWidgetItem(value))

    def refresh_quarantine(self) -> None:
        rows = self.database.list_quarantine()
        self.quarantine_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            values = [
                row["id"],
                row["quarantined_at"],
                row["classification"],
                str(row["score"]),
                row["original_path"],
                row["reason"],
            ]
            for column, value in enumerate(values):
                self.quarantine_table.setItem(row_index, column, QTableWidgetItem(value))

    def _selected_quarantine_id(self) -> str | None:
        row = self.quarantine_table.currentRow()
        item = self.quarantine_table.item(row, 0) if row >= 0 else None
        return item.text() if item is not None else None

    def restore_selected(self) -> None:
        item_id = self._selected_quarantine_id()
        if not item_id:
            return
        record = self.database.get_quarantine_record(item_id)
        if record is None:
            return
        original = Path(record["original_path"])
        destination = original
        if destination.exists():
            chosen, _ = QFileDialog.getSaveFileName(
                self, "Choose restore destination", str(original.with_name(original.name + ".restored"))
            )
            if not chosen:
                return
            destination = Path(chosen)
        try:
            restored = self.quarantine_manager.restore(item_id, destination)
            QMessageBox.information(self, "Restored", str(restored))
            self.refresh_all()
        except Exception as exc:
            QMessageBox.critical(self, "Restore failed", str(exc))

    def delete_selected(self) -> None:
        item_id = self._selected_quarantine_id()
        if not item_id:
            return
        answer = QMessageBox.warning(
            self,
            "Permanent deletion",
            "This action cannot be undone. Permanently delete the selected item?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.quarantine_manager.delete(item_id, confirmed=True)
            self.refresh_all()
        except Exception as exc:
            QMessageBox.critical(self, "Delete failed", str(exc))

    def install_rule_bundle(self) -> None:
        bundle, _ = QFileDialog.getOpenFileName(
            self, "Select signed rule bundle", filter="ZIP archives (*.zip)"
        )
        if not bundle:
            return
        key, _ = QFileDialog.getOpenFileName(
            self, "Select Ed25519 public key", filter="PEM files (*.pem)"
        )
        if not key:
            return
        try:
            version = self.update_manager.install_bundle(Path(bundle), Path(key))
            self.pipeline = DetectionPipeline(self.settings, self.database)
            self.scanner = ScanService(self.settings, self.pipeline)
            self.scan_issues.clear()
            QMessageBox.information(self, "Rules installed", f"Version {version}")
            self.refresh_all()
        except Exception as exc:
            QMessageBox.critical(self, "Rule update rejected", str(exc))

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(3000)
        application = QApplication.instance()
        if application is not None:
            application.quit()
        super().closeEvent(event)

