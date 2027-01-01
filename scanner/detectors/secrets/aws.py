"""AWS credential detector.

Identifies AWS access key identifiers. Do not attempt to authenticate
using discovered credentials.
"""

import re
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity
from scanner.interfaces.detector import Detector

ACCESS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")


class AwsDetector(Detector):
    def detect(self, content: Content) -> Iterator[Finding]:
        for number, line in enumerate(content.text.splitlines(), start=1):
            for match in ACCESS_KEY_ID.finditer(line):
                # AWS documentation keys end in EXAMPLE.
                if match.group().endswith("EXAMPLE"):
                    continue
                yield Finding(
                    type="AWS_ACCESS_KEY_ID",
                    # The ID alone cannot sign requests without its secret key.
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    path=content.path,
                    line=number,
                    start=match.start(),
                    end=match.end(),
                    recommendation=(
                        "Check whether the matching secret key is also exposed. "
                        "Deactivate and rotate the key pair."
                    ),
                    source_url=content.source_url,
                )
