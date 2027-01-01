"""Main scanning entry point.

Keep target handling and high-level orchestration here.
Do not implement individual detection patterns in this module.
"""

from pathlib import Path

from scanner.core.engine import Engine
from scanner.core.models import ScanResult
from scanner.core.suppression import IgnoreRules
from scanner.detectors import default_detectors
from scanner.extractors.apk import ApkExtractor
from scanner.extractors.local import LocalExtractor
from scanner.extractors.web import WebExtractor
from scanner.interfaces.extractor import ExtractionError, Extractor


def extractor_for(target: str, allow_private: bool = False) -> Extractor:
    if target.lower().startswith(("http://", "https://")):
        return WebExtractor(allow_private=allow_private)
    if Path(target).suffix.lower() in (".apk", ".aab") and Path(target).is_file():
        return ApkExtractor()
    return LocalExtractor()


def scan(
    target: str,
    extractor: Extractor | None = None,
    ignore: IgnoreRules | None = None,
) -> ScanResult:
    ignore = ignore or IgnoreRules()
    extractor = extractor or extractor_for(target)
    engine = Engine(default_detectors())
    result = ScanResult(target)
    seen_files = set()
    seen_endpoints = set()

    try:
        for content in extractor.extract(target, result.errors, result.skipped):
            seen_files.add(content.path.split("!")[0])
            for finding in engine.inspect(content):
                if ignore.matches(finding):
                    result.suppressed += 1
                    continue
                # One entry per endpoint, however often the bundles repeat it.
                if finding.endpoint:
                    key = (finding.type, finding.endpoint)
                    if key in seen_endpoints:
                        continue
                    seen_endpoints.add(key)
                result.findings.append(finding)
    except ExtractionError as exc:
        result.errors.append(str(exc))

    result.files_scanned = len(seen_files)
    return result
