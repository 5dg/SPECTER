"""Non-executing byte-level inspection helpers for SPECTER."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from typing import Any

from specter_api.filetypes import classify
from specter_api.indicators import MAX_IOC_LENGTH, MAX_IOCS, extract_indicators
from specter_api.rules import HIGH_THRESHOLD, MEDIUM_THRESHOLD
from specter_api.scanning import SCAN_WINDOW, build_views
from specter_api.scoring import capabilities, find_rules, score, suspicious_terms

__all__ = ["MAX_IOCS", "MAX_IOC_LENGTH", "analyze_static_bytes"]


def analyze_static_bytes(data: bytes, filename: str) -> dict[str, Any]:
    """Inspect bytes in memory without execution, persistence, or network access."""
    file_class = classify(data, filename)
    entropy = _entropy(data)
    views = build_views(data)
    indicators = extract_indicators(views)
    findings = find_rules(views, file_class, indicators.reported)
    card = score(file_class, filename, findings, indicators.reported, entropy, len(data))
    risk_score = card.total
    return {
        "filename": filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "file_type": file_class.file_type,
        "file_details": file_class.as_dict(),
        "entropy": round(entropy, 3),
        "iocs": [indicator.as_dict() for indicator in indicators.reported],
        "iocs_truncated": indicators.truncated,
        "ignored_version_strings": indicators.ignored_version_strings,
        "suspicious_terms": suspicious_terms(findings),
        "capabilities": capabilities(findings),
        "mitre_mappings": list(card.techniques.values()),
        "risk_score": risk_score,
        "score_breakdown": card.breakdown,
        "severity": severity(risk_score),
        "safety": {
            "static_analysis_only": True,
            "sample_execution_performed": False,
            "network_activity_performed": False,
            "sample_retained": False,
        },
    }


def severity(risk_score: int) -> str:
    return "high" if risk_score >= HIGH_THRESHOLD else "medium" if risk_score >= MEDIUM_THRESHOLD else "low"


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: Counter[int] = Counter()
    for start in range(0, len(data), SCAN_WINDOW):
        counts.update(data[start : start + SCAN_WINDOW])
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
