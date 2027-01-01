"""Android APK and AAB content extractor.

Reads DEX, resources, the manifest, native libraries and bundled assets,
including Flutter's libapp.so and flutter_assets. Nothing is executed.
"""

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from scanner.core.models import Content
from scanner.extractors.archives import (
    MAX_MEMBER_BYTES,
    MAX_TOTAL_BYTES,
    open_zip,
    read_members,
)
from scanner.extractors.binary import strings_of
from scanner.extractors.sourcemaps import inline_source_maps, unpack_source_map

BINARY_SUFFIXES = {".dex", ".so", ".arsc", ".pb"}
TEXT_SUFFIXES = {
    ".js",
    ".mjs",
    ".cjs",
    ".json",
    ".html",
    ".map",
    ".css",
    ".xml",
    ".txt",
    ".yaml",
    ".yml",
    ".properties",
    ".bundle",
}
# Third-party engine code: large, and nothing in it belongs to the app.
ENGINE_LIBRARIES = {"libflutter.so"}
ABI_PREFERENCE = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
NATIVE = re.compile(r"(?:^|/)lib/([^/]+)/[^/]+\.so$")
BINARY_XML = b"\x03\x00\x08\x00"


def _kind(name: str) -> str | None:
    """Return how to read a member, or None to leave it out."""
    path = PurePosixPath(name)
    suffix = path.suffix.lower()
    if path.name in ENGINE_LIBRARIES:
        return None
    if suffix in BINARY_SUFFIXES or path.name == "AndroidManifest.xml":
        return "binary"
    if suffix in TEXT_SUFFIXES or path.name.startswith(".env"):
        return "text"
    # Apps put configuration in assets under any name.
    return "sniff" if "assets" in path.parts else None


def _one_abi(names: list[str]) -> set[str]:
    """Native libraries to leave out: the same code built for other CPUs."""
    by_abi: dict[str, list[str]] = {}
    for name in names:
        if match := NATIVE.search(name):
            by_abi.setdefault(match[1], []).append(name)
    if not by_abi:
        return set()
    chosen = next((abi for abi in ABI_PREFERENCE if abi in by_abi), min(by_abi))
    return {name for abi, group in by_abi.items() if abi != chosen for name in group}


class ApkExtractor:
    def __init__(
        self,
        max_member_bytes: int = MAX_MEMBER_BYTES,
        max_total_bytes: int = MAX_TOTAL_BYTES,
    ):
        self.max_member_bytes = max_member_bytes
        self.max_total_bytes = max_total_bytes

    def extract(
        self, target: str, errors: list[str], skipped: list[str]
    ) -> Iterator[Content]:
        with open_zip(target) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            other_abis = _one_abi([m.filename for m in members])
            wanted = []
            for member in members:
                if member.filename in other_abis or not _kind(member.filename):
                    skipped.append(member.filename)
                else:
                    wanted.append(member)

            for name, data in read_members(
                archive,
                wanted,
                errors,
                self.max_member_bytes,
                self.max_total_bytes,
            ):
                yield from self._contents(name, data, skipped)

    def _contents(
        self, name: str, data: bytes, skipped: list[str]
    ) -> Iterator[Content]:
        kind = _kind(name)
        # Compiled XML and Hermes bytecode carry text file names.
        if data.startswith((BINARY_XML, b"\xc6\x1f\xbc\x03")):
            kind = "binary"
        elif kind == "sniff":
            if b"\0" in data[:4096]:
                skipped.append(name)
                return
            kind = "text"

        label = name.replace("!", "%21")
        if kind == "binary":
            yield Content(label, strings_of(data))
            return
        content = Content(label, data.decode("utf-8", errors="replace"))
        if name.endswith(".map"):
            yield from unpack_source_map(content)
        else:
            yield content
            yield from inline_source_maps(content)
