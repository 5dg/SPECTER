from __future__ import annotations

import re
import struct
from dataclasses import dataclass

HEADER_WINDOW = 64 * 1024
MAX_ZIP_ENTRIES = 4096
ZIP_END_SEARCH = 65_557

TEXT_BYTES = bytes([8, 9, 10, 12, 13, 27, *range(32, 127), *range(128, 256)])


@dataclass(frozen=True)
class FileClass:
    file_type: str
    family: str
    description: str
    validated: bool = True
    has_macros: bool = False

    def as_dict(self) -> dict[str, str | bool]:
        return {
            "family": self.family,
            "description": self.description,
            "structure_validated": self.validated,
        }


PE_MACHINES = {
    0x014C: "x86",
    0x0200: "Itanium",
    0x01C0: "ARM",
    0x01C4: "ARM Thumb-2",
    0x8664: "x64",
    0xAA64: "ARM64",
    0x0EBC: "EFI byte code",
}
ELF_KINDS = {1: "relocatable object", 2: "executable", 3: "shared object or PIE", 4: "core dump"}
ELF_MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "x64", 183: "ARM64", 243: "RISC-V"}
MACH_O_MAGICS = {
    b"\xfe\xed\xfa\xce": (">", "32-bit"),
    b"\xce\xfa\xed\xfe": ("<", "32-bit"),
    b"\xfe\xed\xfa\xcf": (">", "64-bit"),
    b"\xcf\xfa\xed\xfe": ("<", "64-bit"),
}
MACH_O_CPUS = {7: "x86", 12: "ARM", 18: "PowerPC"}

SIMPLE_SIGNATURES = (
    (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        "ole_compound",
        "document",
        "OLE compound file (legacy Office, MSI or similar)",
    ),
    (b"{\\rtf", "rtf", "document", "Rich Text Format document"),
    (b"\x1f\x8b\x08", "gzip", "archive", "gzip compressed data"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "archive", "7-Zip archive"),
    (b"Rar!\x1a\x07\x00", "rar", "archive", "RAR archive, version 4 or earlier"),
    (b"Rar!\x1a\x07\x01\x00", "rar", "archive", "RAR archive, version 5"),
    (b"\xfd7zXZ\x00", "xz", "archive", "XZ compressed data"),
    (b"\x28\xb5\x2f\xfd", "zstd", "archive", "Zstandard compressed data"),
    (b"MSCF\x00\x00\x00\x00", "cab", "archive", "Microsoft Cabinet archive"),
    (b"\x89PNG\r\n\x1a\n", "png", "image", "PNG image"),
    (b"\xff\xd8\xff", "jpeg", "image", "JPEG image"),
    (b"GIF87a", "gif", "image", "GIF image"),
    (b"GIF89a", "gif", "image", "GIF image"),
    (b"II*\x00", "tiff", "image", "TIFF image, little-endian"),
    (b"MM\x00*", "tiff", "image", "TIFF image, big-endian"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "windows_shortcut", "shortcut", "Windows shortcut (LNK)"),
)

SHEBANG = re.compile(rb"#![ \t]{0,8}([^\r\n]{1,200})")
HTML_START = re.compile(rb"<(?:!doctype\s+html|html|head|body|script|title|hta:application)\b", re.IGNORECASE)
MARKDOWN_SIGNS = (
    re.compile(rb"^#{1,6} \S", re.MULTILINE),
    re.compile(rb"^ {0,3}```", re.MULTILINE),
    re.compile(rb"\]\((?:https?:|#|\.{0,2}/)"),
    re.compile(rb"^\|[ :|-]{3,200}\|", re.MULTILINE),
)
SCRIPT_SIGNS = {
    "PowerShell": (
        re.compile(rb"\$[a-z_]\w{0,40}\s{0,8}=", re.IGNORECASE),
        re.compile(
            rb"\b(?:get|set|new|invoke|start|write|import|add|remove|test|convertto|convertfrom)-[a-z]{3,40}\b",
            re.IGNORECASE,
        ),
        re.compile(rb"\bparam\s{0,8}\(|\[cmdletbinding|\[parameter|\[system\.|\[convert\]", re.IGNORECASE),
        re.compile(rb"^\s{0,40}(?:powershell|pwsh)(?:\.exe)?\s{1,8}[-/]", re.IGNORECASE | re.MULTILINE),
        re.compile(rb"\biex\b|-(?:eq|ne|match|join|bxor)\b", re.IGNORECASE),
    ),
    "batch": (
        re.compile(rb"^\s{0,40}@?echo\s{1,8}off\b", re.IGNORECASE | re.MULTILINE),
        re.compile(rb"^\s{0,40}@?(?:setlocal|rem |goto |call |if not exist |exit /b)", re.IGNORECASE | re.MULTILINE),
        re.compile(rb"%(?:~?[0-9]|[a-z_]{2,30}%)", re.IGNORECASE),
    ),
    "VBScript or VBA": (
        re.compile(rb"\bcreateobject\s{0,8}\(", re.IGNORECASE),
        re.compile(rb"^\s{0,40}(?:dim|set)\s{1,8}\w{1,60}", re.IGNORECASE | re.MULTILINE),
        re.compile(
            rb"^\s{0,40}(?:end sub|end function|on error resume next|(?:private |public )?sub )",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    "JavaScript": (
        re.compile(rb"\bfunction\b[^\n(]{0,60}\("),
        re.compile(rb"\b(?:var|let|const)\s{1,8}[\w${\[]"),
        re.compile(
            rb"\bactivexobject\s{0,8}\(|\brequire\s{0,8}\(|\bmodule\.exports\b|=>|;\s{0,8}$",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    "Python": (
        re.compile(rb"^(?:import|from)\s{1,8}[\w.]{1,80}", re.MULTILINE),
        re.compile(rb"^\s{0,40}(?:def|class)\s{1,8}\w{1,80}[^\n]{0,200}:", re.MULTILINE),
        re.compile(rb"\b(?:exec|eval|print|__import__)\s{0,8}\("),
    ),
    "shell": (
        re.compile(rb"^\s{0,40}(?:fi|done|esac)\b", re.MULTILINE),
        re.compile(rb"\bif \[|\$\{?\w{1,40}\}?/|\$\("),
        re.compile(rb"\|\s{0,8}(?:ba)?sh\b|/dev/tcp/|\bchmod \+x\b"),
    ),
}
SCRIPT_EXTENSIONS = {
    "ps1": "PowerShell",
    "psm1": "PowerShell",
    "bat": "batch",
    "cmd": "batch",
    "vbs": "VBScript or VBA",
    "vbe": "VBScript or VBA",
    "wsf": "Windows Script File",
    "js": "JavaScript",
    "jse": "JavaScript",
    "py": "Python",
    "sh": "shell",
    "php": "PHP",
}


def file_extension(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].rstrip(". ")
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def classify(data: bytes, filename: str = "") -> FileClass:
    if data.startswith(b"MZ"):
        portable_executable = _classify_mz(data)
        if portable_executable:
            return portable_executable
        return FileClass("text", "binary", "Plain text that begins with the MZ marker", validated=False)
    if data.startswith(b"\x7fELF"):
        return _classify_elf(data)
    if data[:4] in MACH_O_MAGICS or data.startswith((b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")):
        return _classify_mach_o_or_java(data)
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _classify_zip(data)
    if data.startswith(b"%PDF-"):
        return _pdf(data)
    for signature, file_type, family, description in SIMPLE_SIGNATURES:
        if data.startswith(signature):
            return FileClass(file_type, family, description)
    checked = _classify_checked_signature(data)
    if checked:
        return checked
    text = _as_text(data)
    if text is not None:
        return _classify_text(text, filename)
    if b"%PDF-" in data[:1024] and b"%%EOF" in data:
        return _pdf(data)
    return FileClass("unknown_binary", "binary", "Unrecognized binary data", validated=False)


def _pdf(data: bytes) -> FileClass:
    return FileClass("pdf", "document", "PDF document", validated=b"%%EOF" in data[-4096:])


def _classify_mz(data: bytes) -> FileClass | None:
    unvalidated = FileClass(
        "windows_pe_candidate", "executable", "MZ header without a readable PE header", validated=False
    )
    if len(data) < 64:
        return None if _is_text(data) else unvalidated
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    signature = data[offset : offset + 4]
    if offset >= 4 and signature == b"PE\x00\x00" and offset + 26 <= len(data):
        machine, sections = struct.unpack_from("<HH", data, offset + 4)
        optional_size, characteristics, magic = struct.unpack_from("<HHH", data, offset + 20)
        if magic in (0x10B, 0x20B) and 1 <= sections <= 96 and optional_size >= 28:
            bits = "PE32+" if magic == 0x20B else "PE32"
            kind = "DLL" if characteristics & 0x2000 else "executable"
            architecture = PE_MACHINES.get(machine, f"machine 0x{machine:04x}")
            return FileClass(
                "windows_pe_candidate", "executable", f"Windows {bits} {kind}, {architecture}, {sections} sections"
            )
    if offset >= 64 and signature[:2] in (b"NE", b"LE", b"LX"):
        return FileClass("dos_executable", "executable", f"16-bit or mixed {signature[:2].decode()} executable")
    return None if _is_text(data) else unvalidated


def _classify_elf(data: bytes) -> FileClass:
    if len(data) < 20 or data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
        return FileClass("elf", "executable", "ELF signature with an invalid header", validated=False)
    kind, machine = struct.unpack_from("<HH" if data[5] == 1 else ">HH", data, 16)
    bits = "64-bit" if data[4] == 2 else "32-bit"
    return FileClass(
        "elf",
        "executable",
        f"ELF {bits} {ELF_KINDS.get(kind, 'file')}, {ELF_MACHINES.get(machine, f'machine {machine}')}",
        validated=kind in ELF_KINDS,
    )


def _classify_mach_o_or_java(data: bytes) -> FileClass:
    if data[:4] in MACH_O_MAGICS:
        order, bits = MACH_O_MAGICS[data[:4]]
        if len(data) < 28:
            return FileClass("mach_o", "executable", "Truncated Mach-O header", validated=False)
        cpu, _, _, commands = struct.unpack_from(order + "IIII", data, 4)
        architecture = MACH_O_CPUS.get(cpu & 0xFFFFFF)
        return FileClass(
            "mach_o",
            "executable",
            f"Mach-O {bits}, {architecture or 'unknown CPU'}",
            validated=architecture is not None and 0 < commands < 10_000,
        )
    count = struct.unpack_from(">I", data, 4)[0] if len(data) >= 8 else 0
    if 0 < count < 45:
        cpu = struct.unpack_from(">I", data, 8)[0] if len(data) >= 12 else 0
        return FileClass(
            "mach_o",
            "executable",
            f"Mach-O universal binary, {count} architectures",
            validated=cpu & 0xFFFFFF in MACH_O_CPUS,
        )
    major = count & 0xFFFF
    if 45 <= major < 200:
        return FileClass("java_class", "executable", f"Java class file, major version {major}")
    return FileClass("unknown_binary", "binary", "Unrecognized binary data", validated=False)


def _classify_zip(data: bytes) -> FileClass:
    names, validated = _zip_entry_names(data)
    lowered = {name.lower() for name in names}
    if b"[content_types].xml" in lowered:
        macros = any(name.endswith(b"vbaproject.bin") for name in lowered)
        for prefix, label in ((b"word/", "Word"), (b"xl/", "Excel"), (b"ppt/", "PowerPoint"), (b"visio/", "Visio")):
            if any(name.startswith(prefix) for name in lowered):
                suffix = " with a VBA macro project" if macros else ""
                return FileClass("office_open_xml", "document", f"Office Open XML, {label}{suffix}", validated, macros)
    if b"meta-inf/manifest.mf" in lowered:
        return FileClass("zip", "archive", "ZIP archive with a Java manifest (JAR or APK)", validated)
    return FileClass("zip", "archive", f"ZIP archive, {len(names)} entries read", validated)


def _zip_entry_names(data: bytes) -> tuple[list[bytes], bool]:
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - ZIP_END_SEARCH))
    names: list[bytes] = []
    if end >= 0 and end + 22 <= len(data):
        entries, size, offset = struct.unpack_from("<HII", data, end + 10)
        position = offset if data[offset : offset + 4] == b"PK\x01\x02" else max(0, end - size)
        while len(names) < min(entries, MAX_ZIP_ENTRIES) and data[position : position + 4] == b"PK\x01\x02":
            if position + 46 > len(data):
                break
            name_size, extra_size, comment_size = struct.unpack_from("<HHH", data, position + 28)
            names.append(data[position + 46 : position + 46 + name_size])
            position += 46 + name_size + extra_size + comment_size
        if len(names) == min(entries, MAX_ZIP_ENTRIES):
            return names, True
    names = []
    position = 0
    while len(names) < MAX_ZIP_ENTRIES and position >= 0 and position + 30 <= len(data):
        name_size = struct.unpack_from("<H", data, position + 26)[0]
        names.append(data[position + 30 : position + 30 + name_size])
        position = data.find(b"PK\x03\x04", position + 30)
    return names, False


def _classify_checked_signature(data: bytes) -> FileClass | None:
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return FileClass("webp", "image", "WebP image")
    if data.startswith(b"BM") and len(data) >= 30:
        declared, reserved, pixels, header = struct.unpack_from("<IIII", data, 2)
        if reserved == 0 and header in (12, 40, 52, 56, 64, 108, 124) and pixels >= 26:
            return FileClass("bmp", "image", "BMP image", validated=declared == len(data))
    if data.startswith((b"\x00\x00\x01\x00", b"\x00\x00\x02\x00")) and len(data) >= 22:
        count = struct.unpack_from("<H", data, 4)[0]
        first_offset = struct.unpack_from("<I", data, 18)[0]
        if 1 <= count <= 256 and data[9] == 0 and first_offset >= 6 + 16 * count:
            return FileClass("ico", "image", "Windows icon or cursor", validated=first_offset < len(data))
    if data.startswith(b"BZh") and data[3:4].isdigit() and data[4:10] == b"1AY&SY":
        return FileClass("bzip2", "archive", "bzip2 compressed data")
    return None


def _is_text(data: bytes) -> bool:
    if data.translate(None, TEXT_BYTES):
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        high_bytes = len(data) - len(data.translate(None, bytes(range(128, 256))))
        return high_bytes <= 0.3 * len(data)
    return True


def _as_text(data: bytes) -> bytes | None:
    utf16 = _utf16_header(data)
    if utf16 is not None:
        return utf16
    return data[:HEADER_WINDOW] if _is_text(data) else None


def _utf16_header(data: bytes) -> bytes | None:
    window = data[: 2 * HEADER_WINDOW]
    window = window[: len(window) & ~1]
    if window.startswith(b"\xff\xfe"):
        encoding = "utf-16-le"
    elif window.startswith(b"\xfe\xff"):
        encoding = "utf-16-be"
    elif len(window) >= 16 and window.count(0) >= 0.4 * len(window):
        encoding = "utf-16-le" if window[1::2].count(0) > window[::2].count(0) else "utf-16-be"
    else:
        return None
    decoded = window.decode(encoding, errors="replace").lstrip("\ufeff").encode("utf-8", errors="replace")
    return decoded if decoded and not decoded.translate(None, TEXT_BYTES) else None


def _classify_text(text: bytes, filename: str) -> FileClass:
    head = text[:HEADER_WINDOW].removeprefix(b"\xef\xbb\xbf").lstrip()
    shebang = SHEBANG.match(head)
    if shebang:
        interpreter = shebang.group(1).decode("latin-1").strip()
        return FileClass("script", "script", f"Script run by {interpreter}")
    if head[:5].lower() == b"<?php":
        return FileClass("script", "script", "PHP script")
    if head.startswith(b"<"):
        if HTML_START.search(head[:4096]):
            return FileClass("html", "markup", "HTML document")
        if head.startswith(b"<?xml") or head.startswith(b"<svg"):
            return FileClass("xml", "markup", "SVG image" if b"<svg" in head[:4096] else "XML document")
    extension_language = SCRIPT_EXTENSIONS.get(file_extension(filename))
    if extension_language:
        return FileClass("script", "script", f"{extension_language} script, by file name", validated=False)
    if sum(bool(sign.search(head)) for sign in MARKDOWN_SIGNS) < 2:
        matches = {language: sum(bool(sign.search(head)) for sign in signs) for language, signs in SCRIPT_SIGNS.items()}
        language = max(matches, key=lambda name: matches[name])
        if matches[language] >= 2:
            return FileClass("script", "script", f"Probable {language} script", validated=False)
    return FileClass("text", "text", "Plain text")
