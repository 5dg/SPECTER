"""SPECTER: safe, static artifact triage for defensive research."""

from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request, status

from specter_api.analysis import analyze_static_bytes

app = FastAPI(
    title="SPECTER",
    version="0.1.0",
    description="A non-executing static artifact-triage and threat-intelligence API.",
)
MAX_SAMPLE_BYTES = 5 * 1024 * 1024
analyses: list[dict] = []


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
    content_length = int(request.headers.get("content-length", "0"))
    if content_length > MAX_SAMPLE_BYTES:
        raise HTTPException(status_code=413, detail="Sample exceeds the 5 MiB static-analysis limit.")
    data = await request.body()
    if not data:
        raise HTTPException(status_code=422, detail="A non-empty raw sample body is required.")
    if len(data) > MAX_SAMPLE_BYTES:
        raise HTTPException(status_code=413, detail="Sample exceeds the 5 MiB static-analysis limit.")

    filename = request.headers.get("x-specter-filename", "unnamed-artifact")
    analysis = analyze_static_bytes(data, filename=filename[:255])
    analysis["id"] = str(uuid4())
    analysis["analyzed_at"] = datetime.now(UTC).isoformat()
    analyses.insert(0, analysis)
    return analysis


@app.get("/api/analyses")
def list_analyses() -> dict:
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
