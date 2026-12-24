import base64
import struct

from specter_api.analysis import analyze_static_bytes

HOST = "https://files.vendor-updates.net"
ENCODED_TEXT = base64.b64encode("Write-Output 'inert fixture text'".encode("utf-16-le")).decode()


def inert(text: str) -> str:
    return text.replace("~", "")


def portable_executable(body: bytes = b"", magic: int = 0x20B, characteristics: int = 0) -> bytes:
    header = bytearray(512)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 128)
    header[128:132] = b"PE\x00\x00"
    struct.pack_into("<HH", header, 132, 0x8664, 3)
    struct.pack_into("<HHH", header, 148, 240, characteristics, magic)
    return bytes(header) + body


def strings(*values: str, encoding: str = "ascii") -> bytes:
    terminator = "\x00".encode(encoding)
    return b"".join(inert(value).encode(encoding) + terminator for value in values)


def analyze(content: bytes | str, filename: str = "sample.bin") -> dict:
    return analyze_static_bytes(inert(content).encode() if isinstance(content, str) else content, filename)


def technique_ids(result: dict) -> set[str]:
    return {mapping["technique_id"] for mapping in result["mitre_mappings"]}


def breakdown_ids(result: dict) -> set[str]:
    return {item["id"] for item in result["score_breakdown"]}
