from fastapi.testclient import TestClient

from apps.api.main import app


client = TestClient(app)


def test_health_endpoint() -> None:
    response = client.get("/health")

    assert response.status_code == 200

    body = response.json()

    assert body["application"] == "SentinelForge"
    assert body["status"] == "healthy"
    assert body["version"] == "0.1.0"
    assert body["timestamp"]
