from __future__ import annotations

import mmap
from pathlib import Path
from typing import Any

from aegisam.models import EngineFinding, FileContext


class YaraEngine:
    name = "yara"

    def __init__(self, rules_dir: Path, timeout_seconds: int = 5) -> None:
        self.rules_dir = rules_dir
        self.timeout_seconds = timeout_seconds
        self._compiled: Any | None = None
        self._compile_error: str | None = None
        self._compile_rules()

    @property
    def compile_error(self) -> str | None:
        return self._compile_error

    def _compile_rules(self) -> None:
        try:
            import yara

            rule_paths = sorted(
                [*self.rules_dir.glob("*.yar"), *self.rules_dir.glob("*.yara")]
            )
            if not rule_paths:
                self._compile_error = "No YARA rule files found"
                return
            namespaces = {f"rules_{index}": path for index, path in enumerate(rule_paths)}
            if all(str(path).isascii() for path in rule_paths):
                self._compiled = yara.compile(filepaths={k: str(p) for k, p in namespaces.items()})
            else:
                self._compiled = yara.compile(
                    sources={k: p.read_text(encoding="utf-8-sig") for k, p in namespaces.items()},
                    includes=False,
                )
        except ImportError:
            self._compile_error = "yara-python is not installed"
        except Exception as exc:
            self._compile_error = f"YARA compilation failed: {exc}"

    def analyze(self, context: FileContext) -> EngineFinding:
        if self._compiled is None:
            return EngineFinding(
                engine=self.name,
                score=0.0,
                available=False,
                error=self._compile_error or "YARA rules are unavailable",
            )
        try:
            # Python opens Unicode paths; avoid a file-sized heap copy or split matches.
            with context.path.open("rb") as handle:
                if handle.seek(0, 2) == 0:
                    matches = self._compiled.match(data=b"", timeout=self.timeout_seconds)
                else:
                    with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                        matches = self._compiled.match(data=data, timeout=self.timeout_seconds)
        except Exception as exc:
            return EngineFinding(
                engine=self.name,
                score=0.0,
                available=False,
                error=f"YARA scan failed: {exc}",
            )
        details = []
        confidence = 0.0
        for match in matches:
            raw_confidence = match.meta.get("confidence", 0.85)
            try:
                confidence = max(confidence, float(raw_confidence))
            except (TypeError, ValueError):
                confidence = max(confidence, 0.85)
            details.append(
                {
                    "rule": match.rule,
                    "namespace": match.namespace,
                    "tags": list(match.tags),
                    "meta": dict(match.meta),
                }
            )
        return EngineFinding(
            engine=self.name,
            score=confidence,
            reasons=[f"Matched YARA rule {item['rule']}" for item in details],
            metadata={"matches": details},
        )

