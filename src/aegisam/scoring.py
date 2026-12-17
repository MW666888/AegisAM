from __future__ import annotations

from aegisam.models import Classification, EngineFinding, classification_for_score


class RiskScorer:
    WEIGHTS = {"yara": 35, "pe": 25, "entropy": 15, "behavior": 25}

    def score(
        self, findings: list[EngineFinding], known_bad: bool = False
    ) -> tuple[int, Classification]:
        if known_bad:
            return 100, Classification.MALICIOUS
        by_engine = {finding.engine: finding for finding in findings}
        total = 0.0
        for engine, weight in self.WEIGHTS.items():
            finding = by_engine.get(engine)
            if finding is not None and finding.available:
                total += weight * finding.score
        rounded = min(100, round(total))
        classification = classification_for_score(rounded)
        if classification == Classification.CLEAN and any(
            not f.available or f.error for f in findings
        ):
            classification = Classification.INCOMPLETE
        return rounded, classification

