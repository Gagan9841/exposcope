"""Private key exposure detector.

PEM and PGP libraries contain the header text as a constant, so a header is
rated high only when key material follows it.
"""

import re
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity

HEADER = re.compile(
    r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----"
    r"|-----BEGIN PGP PRIVATE KEY BLOCK-----"
)
KEY_MATERIAL = re.compile(r"[A-Za-z0-9+/]{40,}")
LOOKAHEAD = 300


class PrivateKeyDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for number, line, following in _lines_with_context(content.text):
            for match in HEADER.finditer(line):
                after = (line[match.end() :] + following)[:LOOKAHEAD]
                has_key = bool(KEY_MATERIAL.search(after.split("-----END")[0]))
                yield Finding(
                    type="PRIVATE_KEY",
                    severity=Severity.CRITICAL if has_key else Severity.LOW,
                    confidence=Confidence.HIGH if has_key else Confidence.LOW,
                    path=content.path,
                    line=number,
                    start=match.start(),
                    end=match.end(),
                    recommendation=(
                        "Treat the key as compromised: replace it everywhere it "
                        "is trusted."
                    ),
                    source_url=content.source_url,
                )


def _lines_with_context(text: str) -> Iterator[tuple[int, str, str]]:
    """Yield each line with the start of the text that follows it."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if "PRIVATE KEY" in line:
            following = "\n".join(lines[index + 1 : index + 6])
            yield index + 1, line, "\n" + following
