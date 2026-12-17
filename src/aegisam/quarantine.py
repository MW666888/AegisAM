from __future__ import annotations

import os
import shutil
import uuid
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path

from aegisam.config import Settings
from aegisam.models import ScanResult
from aegisam.storage import Database
from aegisam.utils import is_within, sha256_file


class QuarantineError(RuntimeError):
    pass


class QuarantineManager:
    def __init__(self, settings: Settings, database: Database) -> None:
        self.settings = settings
        self.database = database

    def quarantine(
        self, path: Path | str, result: ScanResult, owner: str = "local-user"
    ) -> dict[str, object]:
        source = Path(path).expanduser().resolve()
        if not source.is_file():
            raise QuarantineError(f"Cannot quarantine a missing file: {source}")
        if is_within(source, self.settings.quarantine_dir):
            raise QuarantineError("File is already inside quarantine")
        current_digest = sha256_file(source)
        if not result.sha256 or current_digest != result.sha256:
            raise QuarantineError(
                "File hash changed after scanning; rescan before quarantining"
            )

        item_id = uuid.uuid4().hex
        storage_name = item_id
        destination = self.settings.quarantine_dir / storage_name
        self._move_verified(source, destination, current_digest)
        with suppress(OSError):
            os.chmod(destination, 0o600)

        reasons = [
            reason
            for finding in result.findings
            for reason in finding.reasons
        ]
        now = datetime.now(UTC).isoformat()
        record: dict[str, object] = {
            "id": item_id,
            "storage_name": storage_name,
            "original_path": str(source),
            "sha256": current_digest,
            "classification": result.classification.value,
            "score": result.score,
            "reason": "; ".join(reasons) or result.classification.value,
            "rule_version": result.rule_version,
            "owner": owner,
            "quarantined_at": now,
            "updated_at": now,
            "status": "active",
            "restored_path": None,
        }
        try:
            self.database.add_quarantine_record(record)
        except Exception:
            self._move_verified(destination, source, current_digest)
            raise
        return record

    def restore(
        self, item_id: str, destination: Path | str | None = None
    ) -> Path:
        record = self._active_record(item_id)
        stored = self.settings.quarantine_dir / str(record["storage_name"])
        if not stored.is_file():
            raise QuarantineError("Quarantined content is missing")
        expected_hash = str(record["sha256"])
        if sha256_file(stored) != expected_hash:
            raise QuarantineError("Quarantined content failed integrity verification")
        target = (
            Path(destination).expanduser()
            if destination is not None
            else Path(str(record["original_path"]))
        )
        target = target.resolve()
        if target.exists():
            raise FileExistsError(f"Restore destination already exists: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        self._move_verified(stored, target, expected_hash)
        self.database.update_quarantine_status(item_id, "restored", str(target))
        return target

    def delete(self, item_id: str, confirmed: bool = False) -> None:
        if not confirmed:
            raise QuarantineError("Permanent deletion requires explicit confirmation")
        record = self._active_record(item_id)
        stored = self.settings.quarantine_dir / str(record["storage_name"])
        if stored.exists():
            stored.unlink()
        self.database.update_quarantine_status(item_id, "deleted")

    def _active_record(self, item_id: str) -> dict[str, object]:
        record = self.database.get_quarantine_record(item_id)
        if record is None:
            raise QuarantineError(f"Unknown quarantine item: {item_id}")
        if record["status"] != "active":
            raise QuarantineError(f"Quarantine item is {record['status']}")
        return record

    @staticmethod
    def _move_verified(source: Path, destination: Path, expected_hash: str) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        temp = destination.with_name(destination.name + ".partial")
        if temp.exists():
            temp.unlink()
        same_volume = source.drive.lower() == destination.drive.lower()
        if same_volume:
            os.replace(source, destination)
        else:
            shutil.copy2(source, temp)
            if sha256_file(temp) != expected_hash:
                temp.unlink(missing_ok=True)
                raise QuarantineError("Copy verification failed")
            os.replace(temp, destination)
            source.unlink()
        if sha256_file(destination) != expected_hash:
            raise QuarantineError("Destination hash does not match source")

