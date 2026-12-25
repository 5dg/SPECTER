import asyncio
import os
from multiprocessing.connection import wait

import httpx
from fastapi.testclient import TestClient
from specter_api import workers
from specter_api.main import MAX_SAMPLE_BYTES, app


def test_stopped_worker_gives_503_and_the_next_request_succeeds():
    client = TestClient(app)
    assert client.post("/api/analyze", content=b"first").status_code == 201

    for process in list(workers._pool._processes.values()):
        process.kill()
        process.join()

    assert client.post("/api/analyze", content=b"second").status_code == 503
    assert client.post("/api/analyze", content=b"third").status_code == 201


def test_workers_stop_with_the_application():
    with TestClient(app) as client:
        assert client.post("/api/analyze", content=b"fixture").status_code == 201
        processes = list(workers._pool._processes.values())

    assert processes
    for process in processes:
        assert wait([process.sentinel], timeout=10)


def test_other_requests_are_answered_while_a_large_sample_is_analyzed():
    async def scenario() -> int:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test", timeout=60) as client:
            await client.post("/api/analyze", content=b"warm up")
            analysis = asyncio.create_task(client.post("/api/analyze", content=os.urandom(MAX_SAMPLE_BYTES)))
            answered = 0
            while not analysis.done():
                assert (await client.get("/api/health")).status_code == 200
                answered += not analysis.done()
                await asyncio.sleep(0.01)
            assert analysis.result().status_code == 201
            return answered

    assert asyncio.run(scenario()) >= 5
