from specter_api.analysis import MAX_IOCS, MAX_IOC_LENGTH, analyze_static_bytes


def test_ioc_extraction_bounds_count_and_value_length():
    long_url = b"https://example.invalid/" + b"a" * (MAX_IOC_LENGTH * 2)
    repeated_urls = b" ".join(
        f"https://host-{index}.invalid/path".encode() for index in range(MAX_IOCS + 20)
    )

    result = analyze_static_bytes(long_url + b" " + repeated_urls, "fixture.bin")

    assert len(result["iocs"]) == MAX_IOCS
    assert all(len(item["value"]) <= MAX_IOC_LENGTH for item in result["iocs"])
