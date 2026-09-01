from fastapi.testclient import TestClient

from specter_api.main import analyses, app


def test_analysis_history_is_bounded():
    analyses.clear()
    analyses.extend(
        {
            "id": str(index),
            "risk_score": 0,
            "severity": "low",
            "safety": {"sample_retained": False},
        }
        for index in range(101)
    )

    response = TestClient(app).get("/api/analyses")

    assert response.status_code == 200
    assert response.json()["total"] == 100
    assert len(response.json()["items"]) == 100
