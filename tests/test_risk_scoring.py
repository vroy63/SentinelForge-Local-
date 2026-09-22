import pytest

from tools.risk_scoring import compute_priority_score


def test_critical_cvss_with_kev_scores_highest() -> None:
    score, rationale = compute_priority_score(cvss_score=9.8, epss_score=0.94, is_kev=True)
    assert score == pytest.approx(39.2 + 28.2 + 30.0, abs=0.1)
    assert "actively exploited" in rationale


def test_low_cvss_no_kev_scores_lowest() -> None:
    score, rationale = compute_priority_score(cvss_score=2.0, epss_score=0.01, is_kev=False)
    assert score < 15.0
    assert "not currently in KEV catalog" in rationale


def test_score_is_deterministic_for_same_inputs() -> None:
    score_a, _ = compute_priority_score(cvss_score=7.5, epss_score=0.3, is_kev=False)
    score_b, _ = compute_priority_score(cvss_score=7.5, epss_score=0.3, is_kev=False)
    assert score_a == score_b


def test_kev_always_adds_exactly_30_points() -> None:
    without_kev, _ = compute_priority_score(cvss_score=5.0, epss_score=0.2, is_kev=False)
    with_kev, _ = compute_priority_score(cvss_score=5.0, epss_score=0.2, is_kev=True)
    assert with_kev - without_kev == pytest.approx(30.0)


def test_rejects_out_of_range_cvss() -> None:
    with pytest.raises(ValueError):
        compute_priority_score(cvss_score=11.0, epss_score=0.5, is_kev=False)


def test_rejects_out_of_range_epss() -> None:
    with pytest.raises(ValueError):
        compute_priority_score(cvss_score=5.0, epss_score=1.5, is_kev=False)