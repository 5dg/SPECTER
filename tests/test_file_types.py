import gzip
import io
import struct
import zipfile

import pytest
from samples import analyze, portable_executable


def zip_of(*names: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            archive.writestr(name, "fixture")
    return buffer.getvalue()


ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HH", 2, 62) + bytes(44)
MACH_O = struct.pack("<IIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 20, 1000, 0)
MACH_O_UNIVERSAL = struct.pack(">IIII", 0xCAFEBABE, 2, 0x01000007, 3) + bytes(40)
JAVA_CLASS = b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + bytes(30)
BMP = b"BM" + struct.pack("<IIII", 58, 0, 54, 40) + bytes(40)
ICO = struct.pack("<HHH", 0, 1, 1) + bytes(8) + struct.pack("<II", 4, 22) + bytes(4)


@pytest.mark.parametrize(
    ("content", "file_type", "family"),
    [
        (portable_executable(), "windows_pe_candidate", "executable"),
        (ELF, "elf", "executable"),
        (MACH_O, "mach_o", "executable"),
        (MACH_O_UNIVERSAL, "mach_o", "executable"),
        (JAVA_CLASS, "java_class", "executable"),
        (b"%PDF-1.7\n1 0 obj\nendobj\n%%EOF\n", "pdf", "document"),
        (b"\x00\x01%PDF-1.7\n%%EOF\n", "pdf", "document"),
        (zip_of("notes.txt"), "zip", "archive"),
        (zip_of("[Content_Types].xml", "word/document.xml"), "office_open_xml", "document"),
        (zip_of("[Content_Types].xml", "xl/workbook.xml"), "office_open_xml", "document"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(504), "ole_compound", "document"),
        (b"{\\rtf1 text}", "rtf", "document"),
        (gzip.compress(b"text"), "gzip", "archive"),
        (b"7z\xbc\xaf\x27\x1c" + bytes(26), "7z", "archive"),
        (b"Rar!\x1a\x07\x00" + bytes(20), "rar", "archive"),
        (b"Rar!\x1a\x07\x01\x00" + bytes(20), "rar", "archive"),
        (b"\x89PNG\r\n\x1a\n" + bytes(20), "png", "image"),
        (b"\xff\xd8\xff\xe0" + bytes(20), "jpeg", "image"),
        (b"GIF89a" + bytes(20), "gif", "image"),
        (b"RIFF\x10\x00\x00\x00WEBPVP8 ", "webp", "image"),
        (BMP, "bmp", "image"),
        (ICO, "ico", "image"),
        (b"#!/usr/bin/env python3\nprint('hi')\n", "script", "script"),
        (b"@echo off\r\nset NAME=%~1\r\n", "script", "script"),
        (b"<!DOCTYPE html><html></html>", "html", "markup"),
        ("\ufeff<html><body>hi</body></html>".encode("utf-16-le"), "html", "markup"),
        (b"<?xml version='1.0'?><a/>", "xml", "markup"),
        (b"An ordinary note.\n", "text", "text"),
        ("Grüße aus Köln".encode(), "text", "text"),
        ("A note saved as wide text".encode("utf-16-le"), "text", "text"),
    ],
)
def test_valid_content_is_classified_and_validated(content, file_type, family):
    result = analyze(content)

    assert (result["file_type"], result["file_details"]["family"]) == (file_type, family)
    if result["file_details"]["description"] != "Probable batch script":
        assert result["file_details"]["structure_validated"] is True


@pytest.mark.parametrize(
    ("content", "file_type"),
    [
        (b"MZ" + bytes(200), "windows_pe_candidate"),
        (portable_executable()[:140], "windows_pe_candidate"),
        (portable_executable(magic=0x9999), "windows_pe_candidate"),
        (b"MZ" + b"\xff" * 200, "windows_pe_candidate"),
        (b"\x7fELF\x09\x09\x09" + bytes(20), "elf"),
        (b"\x7fELF", "elf"),
        (b"\xcf\xfa\xed\xfe", "mach_o"),
        (zip_of("notes.txt")[:40], "zip"),
        (b"PK\x03\x04", "zip"),
        (b"%PDF-1.7 cut", "pdf"),
        (b"\xca\xfe\xba\xbe", "unknown_binary"),
        (b"\x00\x01\x02\x03", "unknown_binary"),
    ],
)
def test_malformed_content_is_not_reported_as_validated(content, file_type):
    result = analyze(content)

    assert result["file_type"] == file_type
    assert result["file_details"]["structure_validated"] is False


@pytest.mark.parametrize(
    "content",
    [
        b"MZ is a pair of initials in this sentence.",
        b"BMW is a car maker, and this is only a sentence about cars.",
        b"The marker %PDF- appears in this sentence.",
        b"PK and 7z are abbreviations.",
    ],
)
def test_text_that_resembles_a_signature_stays_text(content):
    assert analyze(content)["file_type"] == "text"


def test_portable_executable_details_describe_the_header():
    library = analyze(portable_executable(characteristics=0x2000))

    assert library["file_details"]["description"] == "Windows PE32+ DLL, x64, 3 sections"


def test_office_macro_project_is_found_from_archive_names_only():
    result = analyze(zip_of("[Content_Types].xml", "word/document.xml", "word/vbaProject.bin"))

    assert "office_macros" in {item["id"] for item in result["score_breakdown"]}
