from __future__ import annotations

import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from aegisam.config import Settings
from aegisam.engines import EntropyEngine, PEEngine, YaraEngine
from aegisam.models import Classification, EngineFinding, FileContext, ScanResult
from aegisam.scoring import RiskScorer
from aegisam.storage import Database
from aegisam.utils import is_within, load_hash_set, sha256_file

logger = logging.getLogger(__name__)


class DetectionEngine(Protocol):
    name: str

    def analyze(self, context: FileContext) -> EngineFinding: ...


class DetectionPipeline:
    def __init__(self, settings: Settings, database: Database | None = None) -> None:
        self.settings = settings
        self.database = database
        self.scorer = RiskScorer()
        self.yara = YaraEngine(settings.active_rules_dir, settings.yara_timeout_seconds)
        if self.yara.compile_error:
            logger.error("YARA unavailable: %s", self.yara.compile_error)
        self.engines: list[DetectionEngine] = [
            self.yara,
            PEEngine(),
            EntropyEngine(),
        ]

    def scan(self, path: Path | str, persist: bool = True) -> ScanResult:
        started = time.perf_counter()
        target = Path(path).expanduser()
        try:
            result = self._scan_validated(target)
        except Exception as exc:
            logger.warning("Scan failed for %s: %s", target, exc)
            result = ScanResult(
                path=target,
                sha256="",
                size=0,
                score=0,
                classification=Classification.ERROR,
                findings=[],
                error=str(exc),
                rule_version=self.settings.rule_version(),
            )
        result.duration_ms = round((time.perf_counter() - started) * 1000)
        if persist and self.database is not None:
            self.database.save_scan(result)
        return result

    def _scan_validated(self, target: Path) -> ScanResult:
        if os.path.islink(target):
            raise ValueError("Symbolic links and reparse aliases are not scanned")
        if not target.exists():
            raise FileNotFoundError(f"File does not exist: {target}")
        if not target.is_file():
            raise ValueError(f"Not a regular file: {target}")
        if is_within(target, self.settings.quarantine_dir):
            raise ValueError("The quarantine directory is excluded from scanning")
        stat = target.stat()
        if stat.st_size > self.settings.max_file_size:
            raise ValueError(
                f"File exceeds configured limit ({stat.st_size} > {self.settings.max_file_size})"
            )
        with target.open("rb") as handle:
            first_bytes = handle.read(4096)
        digest = sha256_file(target)
        context = FileContext(
            path=target.resolve(),
            size=stat.st_size,
            modified_ns=stat.st_mtime_ns,
            sha256=digest,
            first_bytes=first_bytes,
        )
        trusted = digest in load_hash_set(self.settings.trusted_hashes)
        known_bad = digest in load_hash_set(self.settings.known_bad_hashes)
        hash_finding = EngineFinding(
            engine="hash",
            score=1.0 if known_bad else 0.0,
            reasons=(
                ["SHA-256 is in the local known-bad set"]
                if known_bad
                else (["SHA-256 is in the local trusted set"] if trusted else [])
            ),
            metadata={"known_bad": known_bad, "trusted": trusted},
        )
        if trusted and not known_bad:
            return ScanResult(
                path=context.path,
                sha256=digest,
                size=context.size,
                score=0,
                classification=Classification.CLEAN,
                findings=[hash_finding],
                scanned_at=datetime.now(UTC),
                rule_version=self.settings.rule_version(),
            )
        findings = [hash_finding]
        for engine in self.engines:
            try:
                findings.append(engine.analyze(context))
            except Exception as exc:
                findings.append(
                    EngineFinding(
                        engine=engine.name,
                        score=0.0,
                        available=False,
                        error=f"Unhandled engine failure: {exc}",
                    )
                )
            finding = findings[-1]
            if (finding.error or not finding.available) and not (
                engine is self.yara and self.yara.compile_error
            ):
                logger.warning("%s on %s: %s", engine.name, target, finding.error or "Unavailable")
        score, classification = self.scorer.score(findings, known_bad=known_bad)
        return ScanResult(
            path=context.path,
            sha256=digest,
            size=context.size,
            score=score,
            classification=classification,
            findings=findings,
            scanned_at=datetime.now(UTC),
            rule_version=self.settings.rule_version(),
        )

