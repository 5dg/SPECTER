from fastapi.testclient import TestClient

from specter_api.main import app


def test_malformed_content_length_is_rejected_as_a_client_error():
    response = TestClient(app).post(
        "/api/analyze",
        content=b"fixture",
        headers={"content-length": "not-a-number"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid Content-Length header."
