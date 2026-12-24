"""SPECTER: safe, static artifact triage for defensive research."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request, status

from specter_api.workers import AnalysisUnavailable, analyze_in_worker, shut_down_workers


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    yield
    shut_down_workers()


app = FastAPI(
    title="SPECTER",
    version="0.1.0",
    description="A non-executing static artifact-triage and threat-intelligence API.",
    lifespan=lifespan,
)
MAX_SAMPLE_BYTES = 5 * 1024 * 1024
MAX_ANALYSES = 100
analyses: list[dict] = []


def _trim_analysis_history() -> None:
    del analyses[MAX_ANALYSES:]


@app.get("/api/health")
def health() -> dict[str, str | bool]:
    return {
        "status": "operational",
        "service": "specter",
        "analysis_mode": "static_only",
        "sample_execution_performed": False,
        "network_enrichment_enabled": False,
        "sample_retention_enabled": False,
    }


@app.post("/api/analyze", status_code=status.HTTP_201_CREATED)
async def analyze(request: Request) -> dict:
    raw_content_length = request.headers.get("content-length")
    try:
        content_length = int(raw_content_length) if raw_content_length is not None else None
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid Content-Length header.") from None
    if content_length is not None and (content_length < 0 or content_length > MAX_SAMPLE_BYTES):
        raise HTTPException(status_code=413, detail="Sample exceeds the 5 MiB static-analysis limit.")

    buffer = bytearray()
    async for chunk in request.stream():
        if len(buffer) + len(chunk) > MAX_SAMPLE_BYTES:
            raise HTTPException(status_code=413, detail="Sample exceeds the 5 MiB static-analysis limit.")
        buffer.extend(chunk)
    data = bytes(buffer)
    if not data:
        raise HTTPException(status_code=422, detail="A non-empty raw sample body is required.")

    filename = request.headers.get("x-specter-filename", "unnamed-artifact")
    try:
        analysis = await analyze_in_worker(data, filename[:255])
    except AnalysisUnavailable:
        raise HTTPException(status_code=503, detail="The analysis worker stopped. Submit the sample again.") from None
    analysis["id"] = str(uuid4())
    analysis["analyzed_at"] = datetime.now(UTC).isoformat()
    analyses.insert(0, analysis)
    _trim_analysis_history()
    return analysis


@app.get("/api/analyses")
def list_analyses() -> dict:
    _trim_analysis_history()
    return {
        "total": len(analyses),
        "items": analyses,
        "summary": {
            "high_severity": sum(item["severity"] == "high" for item in analyses),
            "analysis_mode": "static_only",
            "sample_retention_enabled": False,
        },
    }


@app.get("/api/reports/latest")
def latest_report() -> dict:
    _trim_analysis_history()
    priority_analysis = max(analyses, key=lambda item: item["risk_score"], default=None)
    return {
        "total_analyses": len(analyses),
        "priority_analysis": priority_analysis,
        "recommendations": [
            "Validate extracted indicators against approved internal telemetry sources.",
            "Treat static findings as triage evidence, not proof of execution or compromise.",
        ],
        "safety": {
            "static_analysis_only": True,
            "sample_execution_performed": False,
            "network_activity_performed": False,
            "sample_retention_enabled": False,
        },
    }
