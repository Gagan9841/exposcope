"""Local build directory extractor."""

from collections.abc import Iterator
from pathlib import Path

from scanner.core.models import Content
from scanner.extractors.sourcemaps import inline_source_maps, unpack_source_map
from scanner.interfaces.extractor import ExtractionError

EXTENSIONS = {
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
}
MAX_FILE_BYTES = 20 * 1024 * 1024


class LocalExtractor:
    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES):
        self.max_file_bytes = max_file_bytes

    def extract(
        self, target: str, errors: list[str], skipped: list[str]
    ) -> Iterator[Content]:
        root = Path(target)
        if not root.is_dir():
            raise ExtractionError(f"Not a directory: {target}")

        for path in sorted(root.rglob("*")):
            name = path.relative_to(root).as_posix()
            supported = path.suffix.lower() in EXTENSIONS or path.name.startswith(
                ".env"
            )
            if not supported:
                if path.is_file():
                    skipped.append(name)
                continue
            # A symlink in an untrusted build could point anywhere on disk.
            if path.is_symlink():
                errors.append(f"Skipped symlink: {name}")
                continue
            if not path.is_file():
                continue
            try:
                with path.open("rb") as handle:
                    data = handle.read(self.max_file_bytes + 1)
            except OSError as exc:
                errors.append(f"Could not read {name}: {exc.strerror}")
                continue
            if len(data) > self.max_file_bytes:
                errors.append(f"Skipped, over size limit: {name}")
                continue

            content = Content(name, data.decode("utf-8", errors="replace"))
            if path.suffix.lower() == ".map":
                yield from unpack_source_map(content)
            else:
                yield content
                yield from inline_source_maps(content)
