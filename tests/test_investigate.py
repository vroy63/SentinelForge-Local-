from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.main import app
from schemas.case import CaseStatus

client = TestClient(app)

GOLDEN_PCAP = (
    Path(__file__).resolve().parents[1]
    / "evaluation" / "golden_cases" / "brute_force_local" / "brute_force_test.pcap"
)


def test_investigate_populates_real_evidence() -> None:
    assert GOLDEN_PCAP.exists(), f"Golden PCAP not found at {GOLDEN_PCAP}"

    create_response = client.post("/cases", params={"input_hash": "brute_force_test"})
    case_id = create_response.json()["case_id"]

    investigate_response = client.post(
        f"/cases/{case_id}/investigate",
        params={"pcap_path": str(GOLDEN_PCAP)},
    )
    assert investigate_response.status_code == 200

    body = investigate_response.json()
    assert body["status"] == CaseStatus.AWAITING_APPROVAL.value

    evidence_response = client.get(f"/cases/{case_id}/evidence")
    assert evidence_response.status_code == 200

    evidence = evidence_response.json()
    assert len(evidence) > 0

    first = evidence[0]
    assert first["case_id"] == case_id
    assert first["evidence_type"] == "connection"
    assert "connection" in first["summary"].lower()
    assert first["raw_data"]["dst_port"] == 22


def test_investigate_nonexistent_case_returns_404() -> None:
    response = client.post(
        "/cases/does-not-exist/investigate",
        params={"pcap_path": str(GOLDEN_PCAP)},
    )
    assert response.status_code == 404


def test_investigate_missing_pcap_returns_400() -> None:
    create_response = client.post("/cases", params={"input_hash": "missing_pcap_test"})
    case_id = create_response.json()["case_id"]

    response = client.post(
        f"/cases/{case_id}/investigate",
        params={"pcap_path": "/nonexistent/path.pcap"},
    )
    assert response.status_code == 400
