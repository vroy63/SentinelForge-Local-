import yaml

from schemas.evidence import SecurityEvidence
from schemas.detection import FixtureTestResult


def _record_matches_selection(evidence: SecurityEvidence, selection: dict) -> bool:
    """Checks whether one evidence record's raw_data matches all fields
    in a Sigma rule's 'selection' block. This is a deliberately simplified
    field-equality matcher -- real Sigma backends support modifiers
    (contains, startswith, regex, etc.); we support plain equality only,
    which is sufficient for this MVP's connection-based rules."""
    for field, expected_value in selection.items():
        actual_value = evidence.raw_data.get(field)
        if actual_value != expected_value:
            return False
    return True


def evaluate_rule_against_fixture(
    sigma_yaml: str,
    evidence: list[SecurityEvidence],
    match_count_threshold: int,
    fixture_name: str,
    expected_detection: bool,
) -> FixtureTestResult:
    """Tests a Sigma rule's selection criteria against a fixture's evidence.

    This is our own aggregate evaluator, not a real Sigma backend: it counts
    how many evidence records match the rule's 'selection' block, then
    compares that count to a threshold to decide if the rule 'fires'.
    Real Sigma correlation rules do something conceptually similar but with
    more machinery; this is a documented simplification for the MVP.
    """
    parsed = yaml.safe_load(sigma_yaml)
    selection = parsed["detection"]["selection"]

    matched_ids = [
        e.evidence_id for e in evidence
        if _record_matches_selection(e, selection)
    ]

    actual_detection = len(matched_ids) >= match_count_threshold

    return FixtureTestResult(
        fixture_name=fixture_name,
        matched_evidence_ids=matched_ids,
        matched_count=len(matched_ids),
        threshold=match_count_threshold,
        expected_detection=expected_detection,
        actual_detection=actual_detection,
        passed=(actual_detection == expected_detection),
    )