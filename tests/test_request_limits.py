from fastapi.testclient import TestClient

from specter_api.main import MAX_SAMPLE_BYTES, app


def test_malformed_content_length_is_rejected_as_a_client_error():
    response = TestClient(app).post(
        "/api/analyze",
        content=b"fixture",
        headers={"content-length": "not-a-number"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid Content-Length header."


def test_declared_length_over_the_limit_is_rejected():
    response = TestClient(app).post("/api/analyze", content=b"a" * (MAX_SAMPLE_BYTES + 1))

    assert response.status_code == 413


def test_chunked_body_over_the_limit_is_rejected():
    chunks = (b"a" * 65536 for _ in range(MAX_SAMPLE_BYTES // 65536 + 1))
    response = TestClient(app).post("/api/analyze", content=chunks)

    assert "content-length" not in response.request.headers
    assert response.status_code == 413


def test_body_at_the_limit_is_accepted():
    chunks = (b"a" * 65536 for _ in range(MAX_SAMPLE_BYTES // 65536))
    response = TestClient(app).post("/api/analyze", content=chunks)

    assert response.status_code == 201
    assert response.json()["size_bytes"] == MAX_SAMPLE_BYTES


def test_empty_body_is_rejected():
    assert TestClient(app).post("/api/analyze", content=b"").status_code == 422
