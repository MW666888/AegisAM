from aegisam.models import Classification, EngineFinding
from aegisam.scoring import RiskScorer


def test_weighted_score_matches_specification() -> None:
    scorer = RiskScorer()
    score, classification = scorer.score(
        [
            EngineFinding("yara", 1.0),
            EngineFinding("pe", 0.4),
            EngineFinding("entropy", 0.5),
            EngineFinding("behavior", 0.0),
        ]
    )
    assert score == 52
    assert classification == Classification.SUSPICIOUS


def test_known_bad_hash_short_circuits_to_malicious() -> None:
    score, classification = RiskScorer().score([], known_bad=True)
    assert score == 100
    assert classification == Classification.MALICIOUS


def test_unavailable_engine_contributes_zero() -> None:
    score, _ = RiskScorer().score(
        [EngineFinding("yara", 1.0, available=False, error="not installed")]
    )
    assert score == 0

