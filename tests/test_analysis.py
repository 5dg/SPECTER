from specter_api.analysis import analyze_static_bytes


def test_static_analysis_extracts_metadata_iocs_and_non_execution_safety_markers():
    sample = (
        b"MZ"
        + b"\x00" * 32
        + b"https://example.invalid/path "
        + b"198.51.100.8 "
        + b"powershell.exe "
        + b"VirtualAlloc"
    )

    result = analyze_static_bytes(sample, filename="suspicious.exe")

    assert result["filename"] == "suspicious.exe"
    assert result["file_type"] == "windows_pe_candidate"
    assert result["sha256"] == "200387b554f4571cc95ddf9287cebe082136eab13eef9ea86938125e78b34b6b"
    assert result["iocs"] == [
        {
            "type": "url",
            "value": "https://example.invalid/path",
            "confidence": "high",
            "context": "public_name",
            "encoding": "single-byte",
        },
        {
            "type": "ip",
            "value": "198.51.100.8",
            "confidence": "low",
            "context": "private_or_reserved",
            "encoding": "single-byte",
        },
    ]
    assert result["mitre_mappings"] == [
        {
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "confidence": "low",
            "basis": ["powershell_program"],
            "evidence": ["powershell.exe"],
        }
    ]
    assert result["safety"] == {
        "static_analysis_only": True,
        "sample_execution_performed": False,
        "network_activity_performed": False,
        "sample_retained": False,
    }
