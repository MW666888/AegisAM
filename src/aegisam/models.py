from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any


class Classification(StrEnum):
    CLEAN = "clean"
    INCOMPLETE = "incomplete"
    SUSPICIOUS = "suspicious"
    PROBABLE_MALICIOUS = "probable_malicious"
    MALICIOUS = "malicious"
    ERROR = "error"


@dataclass(slots=True, frozen=True)
class FileContext:
    path: Path
    size: int
    modified_ns: int
    sha256: str
    first_bytes: bytes = b""


@dataclass(slots=True)
class EngineFinding:
    engine: str
    score: float
    reasons: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    available: bool = True
    error: str | None = None

    def __post_init__(self) -> None:
        self.score = max(0.0, min(1.0, float(self.score)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "score": self.score,
            "reasons": list(self.reasons),
            "metadata": dict(self.metadata),
            "available": self.available,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> EngineFinding:
        return cls(
            engine=str(value["engine"]),
            score=float(value.get("score", 0.0)),
            reasons=[str(item) for item in value.get("reasons", [])],
            metadata=dict(value.get("metadata", {})),
            available=bool(value.get("available", True)),
            error=value.get("error"),
        )


@dataclass(slots=True)
class ScanResult:
    path: Path
    sha256: str
    size: int
    score: int
    classification: Classification
    findings: list[EngineFinding]
    scanned_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    duration_ms: int = 0
    rule_version: str = "builtin"
    error: str | None = None

    @property
    def engine_errors(self) -> dict[str, str]:
        return {
            f.engine: f.error or "Unavailable"
            for f in self.findings if not f.available or f.error
        }

    @property
    def should_quarantine(self) -> bool:
        return self.classification in {
            Classification.PROBABLE_MALICIOUS,
            Classification.MALICIOUS,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "size": self.size,
            "score": self.score,
            "classification": self.classification.value,
            "findings": [finding.to_dict() for finding in self.findings],
            "scanned_at": self.scanned_at.isoformat(),
            "duration_ms": self.duration_ms,
            "rule_version": self.rule_version,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> ScanResult:
        return cls(
            path=Path(str(value["path"])),
            sha256=str(value.get("sha256", "")),
            size=int(value.get("size", 0)),
            score=int(value.get("score", 0)),
            classification=Classification(str(value.get("classification", "error"))),
            findings=[EngineFinding.from_dict(item) for item in value.get("findings", [])],
            scanned_at=datetime.fromisoformat(str(value["scanned_at"])),
            duration_ms=int(value.get("duration_ms", 0)),
            rule_version=str(value.get("rule_version", "builtin")),
            error=value.get("error"),
        )


def classification_for_score(score: int) -> Classification:
    if score >= 80:
        return Classification.MALICIOUS
    if score >= 60:
        return Classification.PROBABLE_MALICIOUS
    if score >= 30:
        return Classification.SUSPICIOUS
    return Classification.CLEAN

