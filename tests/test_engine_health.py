from pathlib import Path

import pytest

from aegisam.config import DEFAULT_RULE, Settings
from aegisam.models import Classification, EngineFinding, ScanResult
from aegisam.pipeline import DetectionPipeline
from aegisam.scoring import RiskScorer
from aegisam.storage import Database

MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


def test_unicode_rules_and_large_unicode_target(tmp_path: Path) -> None:
    settings = Settings.load(tmp_path / "\u914d\u7f6e")
    pipeline = DetectionPipeline(settings)
    assert not pipeline.yara.compile_error
    folder = tmp_path / "\u6d4b\u8bd5 \U0001f4c1"
    folder.mkdir()
    sample = folder / "\u6587\u4ef6.bin"
    with sample.open("wb") as handle:
        handle.seek(16 * 1024 * 1024 - 10)
        handle.write(MARKER)
    result = pipeline.scan(sample)
    assert not result.engine_errors
    assert (result.classification, result.score) == (Classification.SUSPICIOUS, 35)
    sample.write_bytes(b"")
    assert pipeline.scan(sample).classification == Classification.CLEAN


def test_compile_failure_persists_incomplete(tmp_path: Path) -> None:
    settings = Settings.load(tmp_path / "app")
    (settings.active_rules_dir / "broken.yar").write_text("rule invalid {")
    db = Database(settings.database_path)
    pipeline = DetectionPipeline(settings, db)
    sample = tmp_path / "plain.txt"
    sample.write_bytes(b"plain")
    result = pipeline.scan(sample)
    assert result.classification == Classification.INCOMPLETE
    assert result.engine_errors["yara"] == pipeline.yara.compile_error
    assert db.list_scans(1)[0]["classification"] == "incomplete"
    assert ScanResult.from_dict(result.to_dict()).engine_errors == result.engine_errors
    assert not result.should_quarantine


def test_partial_failure_keeps_positive_findings() -> None:
    failed = EngineFinding("pe", 0.25, error="bad header")
    scorer = RiskScorer()
    assert scorer.score([failed]) == (6, Classification.INCOMPLETE)
    assert scorer.score([failed, EngineFinding("yara", 1)]) == (41, Classification.SUSPICIOUS)
    assert scorer.score([failed], known_bad=True) == (100, Classification.MALICIOUS)


def test_migrate_only_original_rules(tmp_path: Path) -> None:
    settings = Settings.load(tmp_path)
    rule = settings.active_rules_dir / "default.yar"
    original = DEFAULT_RULE.replace("confidence = 1\n", "confidence = 1.0\n").replace(
        'confidence = "0.65"', 'confidence = 0.65'
    )
    rule.write_text(original)
    settings.ensure_layout()
    assert rule.read_text() == DEFAULT_RULE
    custom = original + "// custom\n"
    rule.write_text(custom)
    settings.ensure_layout()
    assert rule.read_text() == custom


def test_malformed_pe_fixture(tmp_path: Path) -> None:
    sample = tmp_path / "06-invalid-header.bin"
    sample.write_bytes(b"MZ - plain text with a simulated header, not an executable.\n")
    result = DetectionPipeline(Settings.load(tmp_path / "app")).scan(sample)
    assert result.classification == Classification.INCOMPLETE
    assert set(result.engine_errors) == {"pe"}


def test_runtime_failure_then_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pipeline = DetectionPipeline(Settings.load(tmp_path / "app"))
    sample = tmp_path / "sample.txt"
    sample.write_bytes(MARKER)

    class TimeoutRules:
        def match(self, **kwargs: object) -> None:
            raise TimeoutError("test timeout")

    with monkeypatch.context() as patch:
        patch.setattr(pipeline.yara, "_compiled", TimeoutRules())
        result = pipeline.scan(sample)
        assert result.classification == Classification.INCOMPLETE
        assert "test timeout" in result.engine_errors["yara"]
    assert pipeline.scan(sample).classification == Classification.SUSPICIOUS


def test_health_badge_and_review_action(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from aegisam.gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    settings = Settings.load(tmp_path / "app")
    (settings.active_rules_dir / "broken.yar").write_text("rule invalid {")
    window = MainWindow(settings.home)
    try:
        sample = tmp_path / "sample.txt"
        sample.write_bytes(b"hello")
        window.on_result(window.pipeline.scan(sample))
        window.refresh_all()
        assert all("Check: YARA" in badge.text() for badge in window.health_badges)
        assert window.results_table.item(0, 4).text() == "Review"
        assert "compilation failed" in window.results_table.item(0, 3).text()
        assert window.last_scan_hint.text() == "Scan incomplete"
    finally:
        window.close()
        app.processEvents()
