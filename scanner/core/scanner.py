"""Main scanning entry point.

Keep target handling and high-level orchestration here.
Do not implement individual detection patterns in this module.
"""

from scanner.core.engine import Engine
from scanner.core.models import ScanResult
from scanner.detectors import default_detectors
from scanner.extractors.local import LocalExtractor
from scanner.extractors.web import WebExtractor
from scanner.interfaces.extractor import ExtractionError, Extractor


def extractor_for(target: str, allow_private: bool = False) -> Extractor:
    if target.lower().startswith(("http://", "https://")):
        return WebExtractor(allow_private=allow_private)
    return LocalExtractor()


def scan(target: str, extractor: Extractor | None = None) -> ScanResult:
    extractor = extractor or extractor_for(target)
    engine = Engine(default_detectors())
    result = ScanResult(target)
    seen_files = set()

    try:
        for content in extractor.extract(target, result.errors, result.skipped):
            seen_files.add(content.path.split("!")[0])
            result.findings.extend(engine.inspect(content))
    except ExtractionError as exc:
        result.errors.append(str(exc))

    result.files_scanned = len(seen_files)
    return result
