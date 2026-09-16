from fastapi.testclient import TestClient

from apps.api.main import app
from schemas.case import CaseStatus

client = TestClient(app)


def test_create_case_returns_expected_defaults() -> None:
    response = client.post("/cases", params={"input_hash": "abc123"})
    assert response.status_code == 200

    body = response.json()
    assert body["input_hash"] == "abc123"
    assert body["status"] == CaseStatus.UPLOADING.value
    assert body["case_id"]
    assert body["created_at"]


def test_get_case_not_found() -> None:
    response = client.get("/cases/does-not-exist")
    assert response.status_code == 404


def test_get_case_after_creation() -> None:
    create_response = client.post("/cases", params={"input_hash": "def456"})
    case_id = create_response.json()["case_id"]

    get_response = client.get(f"/cases/{case_id}")
    assert get_response.status_code == 200
    assert get_response.json()["case_id"] == case_id


def test_case_evidence_starts_empty() -> None:
    create_response = client.post("/cases", params={"input_hash": "ghi789"})
    case_id = create_response.json()["case_id"]

    evidence_response = client.get(f"/cases/{case_id}/evidence")
    assert evidence_response.status_code == 200
    assert evidence_response.json() == []
