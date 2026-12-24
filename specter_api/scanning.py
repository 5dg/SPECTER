from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

SCAN_WINDOW = 128 * 1024
MAX_MATCH_SPAN = 4096
MAX_MATCHES_PER_RULE = 256

UTF16_RUN = re.compile(rb"(?:[\t\n\r -~]\x00){5,1024}+")
UTF16_RUN_REST = re.compile(rb"(?:[\t\n\r -~]\x00){1,1024}+")
ESCAPED_WORD = rb"(?:[a-z]{1,3}[\^`]){4,}[a-z]"
ESCAPED_WORD_PATTERN = re.compile(ESCAPED_WORD)
PRINTABLE = frozenset(bytes([value]) for value in range(32, 127))


@dataclass(frozen=True)
class View:
    encoding: str
    original: bytes
    lowered: bytes
    escapes_removed: bool = False


def build_views(data: bytes) -> list[View]:
    views = [View("single-byte", data, data.lower())]
    wide = _utf16_strings(data)
    if wide:
        views.append(View("utf-16", wide, wide.lower()))
    for view in list(views):
        if any(scan(ESCAPED_WORD_PATTERN, view.lowered)):
            unescaped = view.original.translate(None, b"^`")
            views.append(View(view.encoding, unescaped, unescaped.lower(), escapes_removed=True))
    return views


def scan(pattern: re.Pattern[bytes], data: bytes, start: int = 0, end: int | None = None) -> Iterator[re.Match[bytes]]:
    end = len(data) if end is None else min(end, len(data))
    position = start
    while position < end:
        window_end = min(position + SCAN_WINDOW, end)
        next_position = window_end
        for match in pattern.finditer(data, position, min(window_end + MAX_MATCH_SPAN, end)):
            if match.start() >= window_end:
                break
            yield match
            next_position = max(window_end, match.end())
        position = next_position


def regions_near(data: bytes, anchors: tuple[bytes, ...], reach: int) -> list[tuple[int, int]]:
    regions: list[tuple[int, int]] = []
    for anchor in anchors:
        found = data.find(anchor)
        while found >= 0:
            start = max(0, found - reach)
            end = found + len(anchor) + reach
            last = found
            while (later := data.rfind(anchor, last + 1, end)) > last:
                last = later
                end = last + len(anchor) + reach
            regions.append((start, min(end, len(data))))
            found = data.find(anchor, end - len(anchor) + 1)
    merged: list[tuple[int, int]] = []
    for start, end in sorted(regions):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def _utf16_strings(data: bytes) -> bytes:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace").encode("latin-1", errors="replace")
    pieces: list[bytes] = []
    position = 0
    for match in scan(UTF16_RUN, data):
        start, end = match.span()
        if start < position:
            continue
        while rest := UTF16_RUN_REST.match(data, end):
            end = rest.end()
        ends_with_big_endian_character = (
            start > 0
            and data[start - 1] == 0
            and data[end : end + 1] in PRINTABLE
            and data[end + 1 : end + 2] not in PRINTABLE
        )
        if ends_with_big_endian_character:
            end += 1
        pieces.append(data[start:end:2])
        position = end
    return b"\x00".join(pieces)
