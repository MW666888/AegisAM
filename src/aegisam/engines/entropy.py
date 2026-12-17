from __future__ import annotations

from pathlib import Path

from aegisam.models import EngineFinding, FileContext
from aegisam.utils import shannon_entropy


class EntropyEngine:
    name = "entropy"

    def __init__(self, sample_limit: int = 8 * 1024 * 1024) -> None:
        self.sample_limit = sample_limit

    def analyze(self, context: FileContext) -> EngineFinding:
        data = _sample_file(context.path, context.size, self.sample_limit)
        entropy = shannon_entropy(data)
        if entropy >= 7.6:
            score = 1.0
            reasons = [f"Very high byte entropy ({entropy:.2f} bits/byte)"]
        elif entropy >= 7.2:
            score = 0.7
            reasons = [f"High byte entropy ({entropy:.2f} bits/byte)"]
        elif entropy >= 6.8:
            score = 0.35
            reasons = [f"Moderately high byte entropy ({entropy:.2f} bits/byte)"]
        else:
            score = 0.0
            reasons = []
        return EngineFinding(
            engine=self.name,
            score=score,
            reasons=reasons,
            metadata={"entropy": round(entropy, 4), "sampled_bytes": len(data)},
        )


def _sample_file(path: Path, size: int, limit: int) -> bytes:
    if size <= limit:
        return path.read_bytes()
    chunk = max(1, limit // 3)
    with path.open("rb") as handle:
        beginning = handle.read(chunk)
        handle.seek(max(0, size // 2 - chunk // 2))
        middle = handle.read(chunk)
        handle.seek(max(0, size - chunk))
        end = handle.read(chunk)
    return beginning + middle + end

