from pathlib import Path
from threading import Event

from aegisam.config import Settings
from aegisam.pipeline import DetectionPipeline
from aegisam.scanner import ScanService
from aegisam.storage import Database


def build_scanner(tmp_path: Path) -> ScanService:
    settings = Settings.load(tmp_path / "app")
    database = Database(settings.database_path)
    pipeline = DetectionPipeline(settings, database)
    return ScanService(settings, pipeline)


def test_cancel_stops_streaming_directory_traversal(tmp_path: Path) -> None:
    scanner = build_scanner(tmp_path)
    samples = tmp_path / "samples"
    samples.mkdir()
    for index in range(20):
        (samples / f"sample-{index}.txt").write_text(
            f"safe fixture {index}", encoding="utf-8"
        )

    cancel = Event()

    def cancel_after_first_file(current: int, total: int, path: Path) -> None:
        assert current == 1
        assert total == 0
        assert path.is_file()
        cancel.set()

    results = list(
        scanner.scan_targets(
            [samples],
            cancel=cancel,
            progress=cancel_after_first_file,
        )
    )
    assert len(results) == 1


def test_pre_cancelled_scan_does_not_enumerate_files(tmp_path: Path) -> None:
    scanner = build_scanner(tmp_path)
    samples = tmp_path / "samples"
    samples.mkdir()
    (samples / "sample.txt").write_text("safe fixture", encoding="utf-8")
    cancel = Event()
    cancel.set()

    assert list(scanner.scan_targets([samples], cancel=cancel)) == []
