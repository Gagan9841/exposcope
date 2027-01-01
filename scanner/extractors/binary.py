"""Strings from Android binary formats.

DEX files and Android resource files keep their strings in tables, which are
read directly. Anything else, and any table that does not parse, falls back to
runs of printable characters.
"""

import re
import struct

# Line breaks stay inside a run so that embedded PEM keys remain whole.
PRINTABLE = re.compile(rb"[\t\r\n\x20-\x7e]{6,}")
# Marks where one string ends, so detectors do not read on into the next.
SEPARATOR = "\n\0\n"


def printable_runs(data: bytes) -> list[str]:
    return [run.decode("ascii") for run in PRINTABLE.findall(data)]


def _uleb128(data: bytes, offset: int) -> int:
    """Return the offset just past a ULEB128 number."""
    while data[offset] & 0x80:
        offset += 1
    return offset + 1


def _dex_strings(data: bytes) -> list[str]:
    count, table = struct.unpack_from("<II", data, 0x38)
    strings, budget = [], 2 * len(data)
    for index in range(count):
        (offset,) = struct.unpack_from("<I", data, table + 4 * index)
        start = _uleb128(data, offset)
        end = data.index(0, start)
        # Many entries pointing at one long string would exhaust memory.
        budget -= end - start
        if budget < 0:
            raise ValueError("string table is larger than its file")
        strings.append(data[start:end].decode("utf-8", errors="replace"))
    return strings


def _pool_strings(data: bytes) -> list[str]:
    """Read the string pool of resources.arsc or a binary XML file."""
    (pool,) = struct.unpack_from("<H", data, 2)
    kind, header, _, count, _, flags, first = struct.unpack_from("<HHIIIII", data, pool)
    if kind != 0x0001:
        raise ValueError("no string pool")
    utf8 = flags & 0x100
    strings, budget = [], 2 * len(data)
    for index in range(count):
        (relative,) = struct.unpack_from("<I", data, pool + header + 4 * index)
        at = pool + first + relative
        if utf8:
            # Character count, then byte count, each one or two bytes.
            at += 2 if data[at] & 0x80 else 1
            length = data[at]
            if length & 0x80:
                length = (length & 0x7F) << 8 | data[at + 1]
                at += 1
            at += 1
            encoding = "utf-8"
        else:
            (length,) = struct.unpack_from("<H", data, at)
            at += 2
            if length & 0x8000:
                (low,) = struct.unpack_from("<H", data, at)
                length = (length & 0x7FFF) << 16 | low
                at += 2
            length *= 2
            encoding = "utf-16-le"
        budget -= length
        if budget < 0 or at + length > len(data):
            raise ValueError("string pool is larger than its file")
        strings.append(data[at : at + length].decode(encoding, errors="replace"))
    return strings


def strings_of(data: bytes) -> str:
    """Return the strings in a binary file, one after another."""
    try:
        if data.startswith(b"dex\n"):
            strings = _dex_strings(data)
        elif data.startswith((b"\x02\x00\x0c\x00", b"\x03\x00\x08\x00")):
            strings = _pool_strings(data)
        else:
            strings = printable_runs(data)
    except (struct.error, IndexError, ValueError):
        strings = printable_runs(data)
    return SEPARATOR.join(strings)
