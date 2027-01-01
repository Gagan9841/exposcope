"""Stripe credential detector.

Reports secret and restricted keys. Publishable keys (pk_) are meant to
ship in client applications and are not reported.
"""

import re
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity
from scanner.detectors.matching import find_tokens

KEY = re.compile(r"\b[sr]k_(?P<mode>live|test)_(?P<body>[A-Za-z0-9]{10,})\b")


class StripeDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for number, match in find_tokens(content.text, KEY):
            if len(set(match["body"])) < 5:
                continue
            live = match["mode"] == "live"
            yield Finding(
                type="STRIPE_LIVE_SECRET_KEY" if live else "STRIPE_TEST_SECRET_KEY",
                severity=Severity.CRITICAL if live else Severity.LOW,
                confidence=Confidence.HIGH,
                path=content.path,
                line=number,
                start=match.start(),
                end=match.end(),
                recommendation=(
                    "Roll the key in the Stripe dashboard and keep secret keys "
                    "on the server."
                ),
                source_url=content.source_url,
            )
