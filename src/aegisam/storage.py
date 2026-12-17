from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegisam.models import ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    score INTEGER NOT NULL,
    classification TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_hash ON scans(sha256);

CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY,
    storage_name TEXT NOT NULL UNIQUE,
    original_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    classification TEXT NOT NULL,
    score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    owner TEXT NOT NULL,
    quarantined_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL,
    restored_path TEXT
);
CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status, quarantined_at DESC);
"""


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connection() as connection:
            connection.executescript(SCHEMA)

    def save_scan(self, result: ScanResult) -> int:
        with self.connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO scans(path, sha256, score, classification, scanned_at, duration_ms, result_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(result.path),
                    result.sha256,
                    result.score,
                    result.classification.value,
                    result.scanned_at.isoformat(),
                    result.duration_ms,
                    json.dumps(result.to_dict(), ensure_ascii=False),
                ),
            )
            if cursor.lastrowid is None:
                raise RuntimeError("SQLite did not return an inserted scan identifier")
            return cursor.lastrowid

    def list_scans(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connection() as connection:
            rows = connection.execute(
                "SELECT * FROM scans ORDER BY scanned_at DESC LIMIT ?", (max(1, limit),)
            ).fetchall()
        return [dict(row) for row in rows]

    def add_quarantine_record(self, record: dict[str, Any]) -> None:
        with self.connection() as connection:
            connection.execute(
                """
                INSERT INTO quarantine(
                    id, storage_name, original_path, sha256, classification, score, reason,
                    rule_version, owner, quarantined_at, updated_at, status, restored_path
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["storage_name"],
                    record["original_path"],
                    record["sha256"],
                    record["classification"],
                    record["score"],
                    record["reason"],
                    record["rule_version"],
                    record["owner"],
                    record["quarantined_at"],
                    record["updated_at"],
                    record["status"],
                    record.get("restored_path"),
                ),
            )

    def get_quarantine_record(self, item_id: str) -> dict[str, Any] | None:
        with self.connection() as connection:
            row = connection.execute("SELECT * FROM quarantine WHERE id = ?", (item_id,)).fetchone()
        return dict(row) if row else None

    def list_quarantine(self, include_inactive: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM quarantine"
        params: tuple[str, ...] = ()
        if not include_inactive:
            query += " WHERE status = ?"
            params = ("active",)
        query += " ORDER BY quarantined_at DESC"
        with self.connection() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def update_quarantine_status(
        self, item_id: str, status: str, restored_path: str | None = None
    ) -> None:
        now = datetime.now(UTC).isoformat()
        with self.connection() as connection:
            connection.execute(
                "UPDATE quarantine SET status = ?, restored_path = ?, updated_at = ? WHERE id = ?",
                (status, restored_path, now, item_id),
            )

