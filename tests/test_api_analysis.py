from fastapi.testclient import TestClient

from specter_api.main import app


def test_api_analyzes_raw_bytes_without_retaining_uploaded_sample():
    response = TestClient(app).post(
        "/api/analyze",
        content=b"MZpowershell.exe https://example.invalid",
        headers={"x-specter-filename": "invoice.exe", "content-type": "application/octet-stream"},
    )

    assert response.status_code == 201
    analysis = response.json()
    assert analysis["filename"] == "invoice.exe"
    assert analysis["sha256"]
    assert analysis["safety"]["sample_execution_performed"] is False
    assert analysis["safety"]["sample_retained"] is False
    assert analysis["mitre_mappings"][0]["technique_id"] == "T1059.001"
