from fastapi.testclient import TestClient

from specter_api.main import app


def test_health_declares_static_only_non_execution_mode():
    response = TestClient(app).get("/api/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "operational",
        "service": "specter",
        "analysis_mode": "static_only",
        "sample_execution_performed": False,
        "network_enrichment_enabled": False,
        "sample_retention_enabled": False,
    }
