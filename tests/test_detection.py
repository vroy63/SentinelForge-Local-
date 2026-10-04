from fastapi.testclient import TestClient

from apps.api.main import app

client = TestClient(app)


def test_detection_passes_both_fixtures() -> None:
    create_response = client.post("/cases", params={"input_hash": "detection_test"})
    case_id = create_response.json()["case_id"]

    response = client.post(f"/cases/{case_id}/detection")
    assert response.status_code == 200

    candidate = response.json()
    assert candidate["validation_valid"] is True
    assert len(candidate["fixture_results"]) == 2

    results_by_name = {r["fixture_name"]: r for r in candidate["fixture_results"]}
    assert results_by_name["brute_force_local"]["passed"] is True
    assert results_by_name["brute_force_local"]["actual_detection"] is True
    assert results_by_name["benign_local"]["passed"] is True
    assert results_by_name["benign_local"]["actual_detection"] is False


def test_detection_nonexistent_case_returns_404() -> None:
    response = client.post("/cases/does-not-exist/detection")
    assert response.status_code == 404


def test_approve_requires_detection_to_have_run_first() -> None:
    create_response = client.post("/cases", params={"input_hash": "approve_without_detection_test"})
    case_id = create_response.json()["case_id"]

    response = client.post(f"/cases/{case_id}/detection/approve", params={"approved": True})
    assert response.status_code == 404


def test_approve_succeeds_after_passing_fixtures() -> None:
    create_response = client.post("/cases", params={"input_hash": "approve_test"})
    case_id = create_response.json()["case_id"]

    client.post(f"/cases/{case_id}/detection")

    response = client.post(f"/cases/{case_id}/detection/approve", params={"approved": True})
    assert response.status_code == 200
    assert response.json()["approval_status"] == "approved"


def test_approve_rejects_rule_that_fails_fixtures() -> None:
    create_response = client.post("/cases", params={"input_hash": "fail_fixture_test"})
    case_id = create_response.json()["case_id"]

    # An absurdly high threshold guarantees the malicious fixture's 15
    # connections won't be enough to trigger detection, so it should fail
    # its fixture test and therefore be blocked from approval.
    client.post(
        f"/cases/{case_id}/detection",
        params={"match_count_threshold": 9999},
    )

    response = client.post(f"/cases/{case_id}/detection/approve", params={"approved": True})
    assert response.status_code == 400