
from app import app


def test_health_endpoint():
    client = app.test_client()

    response = client.get("/health")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "healthy"
    assert data["application"] == "Security Assessment Engine"


def test_invalid_scan_type_returns_400():
    client = app.test_client()

    response = client.post(
        "/api/scan",
        json={
            "target": "http://127.0.0.1:8081",
            "scan_type": "invalid"
        }
    )

    assert response.status_code == 400
    assert "error" in response.get_json()


def test_dashboard_loads():
    client = app.test_client()

    response = client.get("/")

    assert response.status_code == 200
