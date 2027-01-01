"""Firebase and Google API key detector.

These keys identify a project and are shipped in web and mobile apps on
purpose, so they are informational.
"""

import re
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity
from scanner.detectors.matching import find_tokens

API_KEY = re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")


class GoogleApiKeyDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for number, match in find_tokens(content.text, API_KEY):
            if len(set(match.group()[4:])) < 5:
                continue
            yield Finding(
                type="GOOGLE_API_KEY",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                path=content.path,
                line=number,
                start=match.start(),
                end=match.end(),
                recommendation=(
                    "Usually public. Restrict it by referrer or app and by API, "
                    "since an unrestricted key can be billed to you by anyone. "
                    "Check your Firebase security rules."
                ),
                source_url=content.source_url,
            )
