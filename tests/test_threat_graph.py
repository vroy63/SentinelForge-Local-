from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.main import app

client = TestClient(app)

GOLDEN_PCAP = (
    Path(__file__).resolve().parents[1]
    / "evaluation" / "golden_cases" / "brute_force_local" / "brute_force_test.pcap"
)


def _create_investigated_and_analyzed_case() -> str:
    create_response = client.post("/cases", params={"input_hash": "threat_graph_test"})
    case_id = create_response.json()["case_id"]
    client.post(f"/cases/{case_id}/investigate", params={"pcap_path": str(GOLDEN_PCAP)})
    client.post(f"/cases/{case_id}/analyze")
    return case_id


def test_threat_graph_maps_bruteforce_to_real_attack_technique() -> None:
    case_id = _create_investigated_and_analyzed_case()
    response = client.post(f"/cases/{case_id}/threat-graph")
    assert response.status_code == 200
    mappings = response.json()
    assert len(mappings) > 0
    top = mappings[0]
    assert top["technique_id"] == "T1110"
    assert top["technique_name"] == "Brute Force"
    assert "credential-access" in top["tactics"]
    assert top["stix_source_url"].startswith("https://attack.mitre.org")
    assert len(top["supporting_evidence_ids"]) > 0


def test_threat_graph_without_hypotheses_returns_400() -> None:
    create_response = client.post("/cases", params={"input_hash": "no_hypotheses_test"})
    case_id = create_response.json()["case_id"]
    response = client.post(f"/cases/{case_id}/threat-graph")
    assert response.status_code == 400


def test_threat_graph_data_contains_evidence_and_technique_nodes() -> None:
    case_id = _create_investigated_and_analyzed_case()
    client.post(f"/cases/{case_id}/threat-graph")
    response = client.get(f"/cases/{case_id}/threat-graph/graph")
    assert response.status_code == 200
    graph_data = response.json()
    node_types = {node["node_type"] for node in graph_data["nodes"]}
    assert "evidence" in node_types
    assert "technique" in node_types
    for edge in graph_data["edges"]:
        assert edge["stix_source_url"].startswith("https://attack.mitre.org")
        assert edge["rationale"]