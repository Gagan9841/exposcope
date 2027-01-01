"""Central detection engine.

Connects extracted content with detectors. It should not contain
detector-specific matching logic.
"""

from collections.abc import Iterable

from scanner.core.models import Content, Finding
from scanner.interfaces.detector import Detector


def _overlaps(a: Finding, b: Finding) -> bool:
    return a.line == b.line and a.start < b.end and b.start < a.end


class Engine:
    def __init__(self, detectors: Iterable[Detector]):
        # Specific detectors run first so generic matches can defer to them.
        self.detectors = sorted(detectors, key=lambda d: d.generic)

    def inspect(self, content: Content) -> list[Finding]:
        findings: list[Finding] = []
        for detector in self.detectors:
            matches = list(detector.detect(content))
            if detector.generic:
                matches = [
                    m for m in matches if not any(_overlaps(m, f) for f in findings)
                ]
            findings.extend(matches)
        return sorted(findings, key=lambda f: (f.line, f.start))
