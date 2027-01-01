"""Internal and non-production host detector."""

from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Severity
from scanner.detectors.endpoints.urls import endpoint_finding, find_urls

TYPES = {
    "loopback": ("LOOPBACK_URL", Severity.INFO),
    "internal": ("INTERNAL_HOST", Severity.LOW),
    "non-production": ("NON_PRODUCTION_HOST", Severity.LOW),
}


class InternalHostDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for url in find_urls(content):
            if url.kind in TYPES:
                kind, severity = TYPES[url.kind]
                yield endpoint_finding(
                    content,
                    url,
                    kind,
                    severity,
                    "Remove development and internal addresses from release builds.",
                )
