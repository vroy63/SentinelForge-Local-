from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from apps.api.main import app
from schemas.hypothesis import Hypothesis

client = TestClient(app)

GOLDEN_PCAP = (
    Path(__file__).resolve().parents[1]
    / "evaluation" / "golden_cases" / "brute_force_local" / "brute_force_test.pcap"
)


def _create_and_investigate_case() -> str:
    create_response = client.post("/cases", params={"input_hash": "analysis_test"})
    case_id = create_response.json()["case_id"]
    client.post(f"/cases/{case_id}/investigate", params={"pcap_path": str(GOLDEN_PCAP)})
    return case_id


def test_analyze_detects_bruteforce_pattern() -> None:
    case_id = _create_and_investigate_case()

    response = client.post(f"/cases/{case_id}/analyze")
    assert response.status_code == 200

    hypotheses = response.json()
    assert len(hypotheses) > 0

    top = hypotheses[0]
    assert "brute-force" in top["claim"].lower() or "brute" in top["claim"].lower()
    assert len(top["supporting_evidence_ids"]) > 0
    assert top["confidence"] > 0


def test_analyze_without_evidence_returns_400() -> None:
    create_response = client.post("/cases", params={"input_hash": "no_evidence_test"})
    case_id = create_response.json()["case_id"]

    response = client.post(f"/cases/{case_id}/analyze")
    assert response.status_code == 400


def test_report_reflects_analysis() -> None:
    case_id = _create_and_investigate_case()
    client.post(f"/cases/{case_id}/analyze")

    response = client.get(f"/cases/{case_id}/report")
    assert response.status_code == 200

    report = response.json()
    assert report["case_id"] == case_id
    assert report["evidence_count"] > 0
    assert len(report["hypotheses"]) > 0


def test_hypothesis_contract_rejects_confidence_without_evidence() -> None:
    with pytest.raises(ValidationError):
        Hypothesis(
            claim="Unsupported claim",
            supporting_evidence_ids=[],
            confidence=0.8,
            next_action="none",
        )
