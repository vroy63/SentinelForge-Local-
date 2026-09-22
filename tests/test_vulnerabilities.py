from fastapi.testclient import TestClient

from apps.api.main import app

client = TestClient(app)


def test_vulnerability_enrichment_returns_real_scored_finding() -> None:
    create_response = client.post("/cases", params={"input_hash": "vuln_test"})
    case_id = create_response.json()["case_id"]

    response = client.post(
        f"/cases/{case_id}/vulnerabilities",
        json=["CVE-2021-44228"],
    )
    assert response.status_code == 200

    findings = response.json()
    assert len(findings) == 1

    finding = findings[0]
    assert finding["cve_id"] == "CVE-2021-44228"
    assert finding["cvss_score"] == 10.0
    assert finding["is_kev"] is True
    assert finding["epss_score"] > 0.9
    assert finding["priority_score"] > 90.0
    assert "CVSS" in finding["priority_rationale"]


def test_vulnerabilities_without_cve_ids_returns_400() -> None:
    create_response = client.post("/cases", params={"input_hash": "empty_cve_test"})
    case_id = create_response.json()["case_id"]

    response = client.post(f"/cases/{case_id}/vulnerabilities", json=[])
    assert response.status_code == 400


def test_vulnerabilities_nonexistent_case_returns_404() -> None:
    response = client.post("/cases/does-not-exist/vulnerabilities", json=["CVE-2021-44228"])
    assert response.status_code == 404