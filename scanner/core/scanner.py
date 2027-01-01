"""Main scanning entry point.

Keep target handling and high-level orchestration here.
Do not implement individual detection patterns in this module.
"""

from scanner.core.engine import Engine
from scanner.core.models import ScanResult
from scanner.detectors.secrets.aws import AwsDetector
from scanner.detectors.secrets.generic import GenericSecretDetector
from scanner.extractors.local import LocalExtractor
from scanner.interfaces.extractor import ExtractionError, Extractor


def scan(target: str, extractor: Extractor | None = None) -> ScanResult:
    extractor = extractor or LocalExtractor()
    engine = Engine([AwsDetector(), GenericSecretDetector()])
    result = ScanResult(target)
    seen_files = set()

    try:
        for content in extractor.extract(target, result.errors):
            seen_files.add(content.path.split("!")[0])
            result.findings.extend(engine.inspect(content))
    except ExtractionError as exc:
        result.errors.append(str(exc))

    result.files_scanned = len(seen_files)
    return result
