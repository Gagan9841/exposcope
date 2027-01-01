"""GitHub credential detector.

Identifies classic and fine-grained GitHub tokens by their prefix.
"""

import re
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity
from scanner.detectors.matching import find_tokens

TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b")


class GitHubDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for number, match in find_tokens(content.text, TOKEN):
            # Documentation placeholders such as ghp_xxxxxxxx...
            body = match.group().split("_", 1)[1]
            if len(set(body)) < 5:
                continue
            yield Finding(
                type="GITHUB_TOKEN",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                path=content.path,
                line=number,
                start=match.start(),
                end=match.end(),
                recommendation="Revoke the token and check its audit log.",
                source_url=content.source_url,
            )
