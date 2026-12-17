from pathlib import Path

import pytest

from aegisam.config import Settings
from aegisam.models import Classification
from aegisam.pipeline import DetectionPipeline
from aegisam.quarantine import QuarantineManager
from aegisam.storage import Database
from aegisam.utils import sha256_file


def test_quarantine_and_restore_round_trip(tmp_path: Path) -> None:
    settings = Settings.load(tmp_path / "app")
    database = Database(settings.database_path)
    pipeline = DetectionPipeline(settings, database)
    manager = QuarantineManager(settings, database)
    sample = tmp_path / "fixture.bin"
    content = b"quarantine round trip fixture"
    sample.write_bytes(content)
    settings.known_bad_hashes.write_text(sha256_file(sample) + "\n", encoding="utf-8")
    result = pipeline.scan(sample, persist=False)
    assert result.classification == Classification.MALICIOUS

    record = manager.quarantine(sample, result)
    assert not sample.exists()
    stored = settings.quarantine_dir / str(record["storage_name"])
    assert stored.read_bytes() == content

    restored = manager.restore(str(record["id"]))
    assert restored == sample.resolve()
    assert restored.read_bytes() == content
    restored_record = database.get_quarantine_record(str(record["id"]))
    assert restored_record is not None
    assert restored_record["status"] == "restored"


def test_quarantine_rejects_changed_file(tmp_path: Path) -> None:
    settings = Settings.load(tmp_path / "app")
    database = Database(settings.database_path)
    pipeline = DetectionPipeline(settings, database)
    manager = QuarantineManager(settings, database)
    sample = tmp_path / "fixture.bin"
    sample.write_bytes(b"version one")
    result = pipeline.scan(sample, persist=False)
    sample.write_bytes(b"version two")
    with pytest.raises(RuntimeError, match="hash changed"):
        manager.quarantine(sample, result)

