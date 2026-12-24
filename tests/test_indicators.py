import pytest
from samples import analyze, portable_executable, strings
from specter_api.analysis import MAX_IOCS


def values(content, kind=None):
    return [item["value"] for item in analyze(content)["iocs"] if kind in (None, item["type"])]


def only(content):
    items = analyze(content)["iocs"]
    assert len(items) == 1
    return items[0]


@pytest.mark.parametrize("encoding", ["ascii", "utf-16-le", "utf-16-be"])
@pytest.mark.parametrize("padding", [b"", b"\x01", b"\x00\x00\x01"])
def test_strings_are_read_in_each_encoding_at_any_alignment(encoding, padding):
    body = padding + strings("http://c2.vendor-updates.net/a", "185.220.101.5", "cmd.exe", encoding=encoding)
    result = analyze(portable_executable(body))

    assert [item["value"] for item in result["iocs"]] == ["http://c2.vendor-updates.net/a", "185.220.101.5"]
    assert result["suspicious_terms"] == ["cmd.exe"]


def test_same_strings_score_the_same_in_single_byte_and_wide_text():
    values = ("power~shell -w hid~den -c x", "http://c2.vendor-updates.net/a")
    narrow = analyze(portable_executable(strings(*values)))
    wide = analyze(portable_executable(strings(*values, encoding="utf-16-le")))

    assert narrow["risk_score"] == wide["risk_score"] >= 30


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (b"See https://a.test-site.net/x). Then", ["https://a.test-site.net/x"]),
        (b"(https://en.wiki-site.net/X_(y))", ["https://en.wiki-site.net/X_(y)"]),
        (b'"https://a.test-site.net/?a=1&amp;b=2"', ["https://a.test-site.net/?a=1&b=2"]),
        (b"https://a.test-site.net/x&quot;&gt;", ["https://a.test-site.net/x"]),
        (b"http://a.one.net/x,http://b.two.net/y", ["http://a.one.net/x", "http://b.two.net/y"]),
        (b"\x86\x1chttp://ocsp.some-ca.net/statusZZ", ["http://ocsp.some-ca.net/stat"]),
        (b"http://%s/x http:/// http://+:80/", []),
    ],
)
def test_urls_are_trimmed_to_the_address(text, expected):
    assert values(text, "url") == expected


def test_url_with_ip_host_is_one_indicator_and_one_contribution():
    result = analyze(b"http://185.220.101.5:8080/x")

    assert [item["type"] for item in result["iocs"]] == ["url"]
    assert [item["id"] for item in result["score_breakdown"]] == ["ip_host_url"]


def test_standalone_ip_already_used_as_url_host_adds_no_points():
    url_only = analyze(b"http://185.220.101.5/x")
    both = analyze(b"http://185.220.101.5/x and 185.220.101.5")

    assert both["risk_score"] == url_only["risk_score"]
    assert len(both["iocs"]) == 2


@pytest.mark.parametrize("text", [b"version 4.8.3.1", b"v4.8.3.1", b'Version="6.0.0.0"', b"FileVersion\x004.8.3.1"])
def test_labelled_versions_are_counted_but_not_listed(text):
    result = analyze(text)

    assert result["iocs"] == []
    assert result["ignored_version_strings"] == 1


@pytest.mark.parametrize(
    ("text", "confidence", "context"),
    [
        (b"4.8.3.1", "low", "ambiguous_version_or_address"),
        (b"version 185.220.101.5", "low", "ambiguous_version_or_address"),
        (b"185.220.101.5", "medium", "public"),
        (b"Reached 185.220.101.5.", "medium", "public"),
        (b"server 5.9.1.2", "high", "public"),
        (b"5.9.1.2:443", "high", "public"),
        (b"10.0.0.8", "low", "private_or_reserved"),
        (b"198.51.100.8", "low", "private_or_reserved"),
        (b"http://192.168.1.1/a", "low", "private_or_reserved_ip_host"),
        (b"http://www.w3.org/2000/svg", "low", "well_known_reference"),
        (b"http://www.w3.org.evil-host.net/a", "high", "public_name"),
        (b"http://3115083013/a", "high", "public_ip_host"),
    ],
)
def test_indicators_carry_confidence_and_context(text, confidence, context):
    item = only(text)

    assert (item["confidence"], item["context"]) == (confidence, context)


@pytest.mark.parametrize("text", [b"1.2.3.4.5", b"999.1.1.1", b"01.02.03.04"])
def test_other_dotted_numbers_are_not_addresses(text):
    assert values(text) == []


def test_low_confidence_indicators_add_no_points():
    assert analyze(b"10.0.0.8 4.8.3.1 http://www.w3.org/2000/svg http://127.0.0.1/a")["risk_score"] == 0


def test_truncation_keeps_the_strongest_indicators_and_is_reported():
    filler = b" ".join(b"http://10.0.%d.%d/a" % (index // 250, index % 250) for index in range(MAX_IOCS * 3))
    result = analyze(filler + b" http://185.220.101.5/x server 91.92.240.7")

    assert result["iocs_truncated"] is True
    assert len(result["iocs"]) == MAX_IOCS
    assert {"http://185.220.101.5/x", "91.92.240.7"} <= {item["value"] for item in result["iocs"]}


def test_exactly_the_limit_is_not_reported_as_truncated():
    result = analyze(b" ".join(b"http://host-%d.net/a" % index for index in range(MAX_IOCS)))

    assert len(result["iocs"]) == MAX_IOCS
    assert result["iocs_truncated"] is False
