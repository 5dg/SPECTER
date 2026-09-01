from fastapi.testclient import TestClient

from specter_api.main import analyses, app


def test_history_and_report_prioritize_the_highest_static_risk_score():
    analyses.clear()
    client = TestClient(app)
    client.post(
        "/api/analyze",
        content=b"plain text",
        headers={"x-specter-filename": "notes.txt"},
    )
    high = client.post(
        "/api/analyze",
        content=b"MZpowershell.exe VirtualAlloc https://example.invalid 198.51.100.8",
        headers={"x-specter-filename": "suspicious.exe"},
    ).json()

    history = client.get("/api/analyses")
    report = client.get("/api/reports/latest")

    assert history.status_code == 200
    assert history.json()["total"] == 2
    assert history.json()["items"][0]["id"] == high["id"]
    assert report.status_code == 200
    assert report.json()["priority_analysis"]["id"] == high["id"]
    assert report.json()["safety"]["sample_execution_performed"] is False
