"""Non-executing byte-level inspection helpers for SPECTER."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Any

MAX_IOCS = 100
MAX_IOC_LENGTH = 2048
URL_PATTERN = re.compile(
    rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{1,2048}", re.IGNORECASE
)
IP_PATTERN = re.compile(rb"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])")


def analyze_static_bytes(data: bytes, filename: str) -> dict[str, Any]:
    """Inspect bytes in memory without execution, persistence, or network access."""
    decoded = data.decode("latin-1", errors="ignore")
    iocs = _extract_iocs(data)
    suspicious_terms = [
        term
        for term in ("powershell.exe", "virtualalloc", "createprocess", "cmd.exe")
        if term in decoded.lower()
    ]
    risk_score = min(100, 15 * len(iocs) + 20 * len(suspicious_terms) + (15 if _entropy(data) > 7.2 else 0))
    return {
        "filename": filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "file_type": "windows_pe_candidate" if data.startswith(b"MZ") else "unknown_binary",
        "entropy": round(_entropy(data), 3),
        "iocs": iocs,
        "suspicious_terms": suspicious_terms,
        "mitre_mappings": (
            [{"technique_id": "T1059.001", "technique_name": "PowerShell"}]
            if "powershell.exe" in suspicious_terms
            else []
        ),
        "risk_score": risk_score,
        "severity": "high" if risk_score >= 60 else "medium" if risk_score >= 30 else "low",
        "safety": {
            "static_analysis_only": True,
            "sample_execution_performed": False,
            "network_activity_performed": False,
            "sample_retained": False,
        },
    }


def _extract_iocs(data: bytes) -> list[dict[str, str]]:
    iocs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for ioc_type, pattern, encoding in (
        ("url", URL_PATTERN, "latin-1"),
        ("ip", IP_PATTERN, "ascii"),
    ):
        for match in pattern.finditer(data):
            value = match.group(0)[:MAX_IOC_LENGTH].decode(encoding)
            key = (ioc_type, value)
            if key in seen:
                continue
            seen.add(key)
            iocs.append({"type": ioc_type, "value": value})
            if len(iocs) >= MAX_IOCS:
                return iocs
    return iocs


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
