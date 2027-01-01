"""Shared data models and result structures.

Contributors should reuse these models instead of creating
incompatible finding structures in individual detectors.
"""

from dataclasses import dataclass, field

from scanner.core.severity import Confidence, Severity


@dataclass(frozen=True)
class Content:
    """Normalized text produced by an extractor.

    For a file embedded in another (a source map entry), path is
    "outer!inner" and line numbers refer to the inner file.
    """

    path: str
    text: str
    source_url: str | None = None


@dataclass(frozen=True)
class Finding:
    """One detection. It deliberately has no field for the matched value."""

    type: str
    severity: Severity
    confidence: Confidence
    path: str
    line: int
    start: int  # offset of the sensitive value within the line, 0-based
    end: int
    recommendation: str
    source_url: str | None = None
    # Set by endpoint detectors only, with anything secret already removed.
    endpoint: str | None = None
    fingerprint: str = ""


@dataclass
class ScanResult:
    target: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    suppressed: int = 0
    errors: list[str] = field(default_factory=list)
    # Deliberately not read, such as images. Does not make a scan incomplete.
    skipped: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        """False when part of the target was not looked at."""
        return self.files_scanned > 0 and not self.errors
