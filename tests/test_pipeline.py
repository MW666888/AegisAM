from pathlib import Path

from aegisam.config import Settings
from aegisam.models import Classification
from aegisam.pipeline import DetectionPipeline
from aegisam.storage import Database
from aegisam.utils import sha256_file


def build_pipeline(tmp_path: Path) -> tuple[Settings, Database, DetectionPipeline]:
    settings = Settings.load(tmp_path / "app")
    database = Database(settings.database_path)
    return settings, database, DetectionPipeline(settings, database)


def test_scan_benign_text_file_persists_result(tmp_path: Path) -> None:
    _, database, pipeline = build_pipeline(tmp_path)
    sample = tmp_path / "hello.txt"
    sample.write_text("hello world\n", encoding="utf-8")
    result = pipeline.scan(sample)
    assert result.classification != Classification.ERROR
    assert result.sha256 == sha256_file(sample)
    assert database.list_scans(1)[0]["path"] == str(sample.resolve())


def test_local_known_bad_hash_is_score_100(tmp_path: Path) -> None:
    settings, _, pipeline = build_pipeline(tmp_path)
    sample = tmp_path / "known-bad.bin"
    sample.write_bytes(b"safe test fixture for known-bad lookup")
    settings.known_bad_hashes.write_text(sha256_file(sample) + "\n", encoding="utf-8")
    result = pipeline.scan(sample, persist=False)
    assert result.score == 100
    assert result.classification == Classification.MALICIOUS


def test_missing_file_returns_explicit_error(tmp_path: Path) -> None:
    _, _, pipeline = build_pipeline(tmp_path)
    result = pipeline.scan(tmp_path / "missing.bin", persist=False)
    assert result.classification == Classification.ERROR
    assert result.error

