"""Safe reading of ZIP-based archives.

Members are read into memory and never written to disk, so a hostile member
name cannot escape anywhere. Sizes are measured while decompressing, because
the sizes an archive declares can be false.
"""

import zipfile
import zlib
from collections.abc import Iterator

from scanner.interfaces.extractor import ExtractionError

MAX_MEMBERS = 20_000
MAX_MEMBER_BYTES = 100 * 1024 * 1024
MAX_TOTAL_BYTES = 500 * 1024 * 1024


def open_zip(path: str) -> zipfile.ZipFile:
    try:
        return zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile, ValueError, NotImplementedError) as exc:
        raise ExtractionError(f"Cannot open archive {path}: {exc}") from exc


def read_members(
    archive: zipfile.ZipFile,
    members: list[zipfile.ZipInfo],
    errors: list[str],
    max_member_bytes: int = MAX_MEMBER_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> Iterator[tuple[str, bytes]]:
    total = 0
    if len(members) > MAX_MEMBERS:
        errors.append(f"Only the first {MAX_MEMBERS} archive members were read")
    for info in members[:MAX_MEMBERS]:
        try:
            with archive.open(info) as handle:
                data = handle.read(max_member_bytes + 1)
        # RuntimeError covers encrypted members.
        except (
            OSError,
            EOFError,
            RuntimeError,
            ValueError,
            zlib.error,
            zipfile.BadZipFile,
            NotImplementedError,
        ) as exc:
            errors.append(f"Could not read {info.filename}: {exc}")
            continue
        if len(data) > max_member_bytes:
            errors.append(f"Skipped, over size limit: {info.filename}")
            continue
        total += len(data)
        if total > max_total_bytes:
            errors.append("Stopped at the total decompressed size limit")
            return
        yield info.filename, data
