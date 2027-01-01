"""Public API endpoint inventory. Informational only."""

import re
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Severity
from scanner.detectors.endpoints.urls import endpoint_finding, find_urls

API_PATH = re.compile(r"/(?:api|graphql|rest|v\d+)(?:/|$)")


class ApiUrlDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for url in find_urls(content):
            if url.kind != "public" or not url.scheme.startswith("http"):
                continue
            if url.host.startswith("api.") or API_PATH.search(url.path):
                yield endpoint_finding(
                    content,
                    url,
                    "API_ENDPOINT",
                    Severity.INFO,
                    "Check that this endpoint enforces authorization.",
                )
