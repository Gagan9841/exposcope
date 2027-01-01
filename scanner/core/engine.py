"""Central detection engine.

Connects extracted content with detectors. It should not contain
detector-specific matching logic.
"""

from collections.abc import Iterable
from dataclasses import replace

from scanner.core.fingerprint import fingerprint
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
                    m
                    for m in matches
                    # An endpoint is not a secret, so it hides nothing.
                    if not any(f.endpoint is None and _overlaps(m, f) for f in findings)
                ]
            findings.extend(matches)
        lines = content.text.splitlines()
        return sorted(
            (self._identify(f, lines) for f in findings),
            key=lambda f: (f.line, f.start),
        )

    @staticmethod
    def _identify(finding: Finding, lines: list[str]) -> Finding:
        """Fingerprint the matched text, unless the detector already did."""
        if finding.fingerprint:
            return finding
        value = finding.endpoint or lines[finding.line - 1][finding.start : finding.end]
        return replace(finding, fingerprint=fingerprint(finding.type, value))
