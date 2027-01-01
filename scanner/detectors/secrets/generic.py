"""Generic secret and credential detector.

Identifies quoted values assigned to credential-like names. A variable name
alone is never reported.
"""

import math
import re
from collections import Counter
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity
from scanner.interfaces.detector import Detector

# The optional backslash matches quotes inside an escaped string, such as
# JSON.parse("{\"apiKey\":\"...\"}"). A name is only tried from its start and is
# length-bounded, which keeps long minified lines fast.
ASSIGNMENT = re.compile(
    r"""(?P<name_quote>\\?["'`])?
    (?P<name>(?<![\w.-])[\w.-]{0,60}?
        (?P<keyword>api[_-]?key|secret|password|passwd|private[_-]?key
            |encryption[_-]?key|access[_-]?token)
        [\w.-]{0,40})
    (?(name_quote)\\?["'`])
    \s*[:=]\s*
    (?P<quote>\\?["'`])
    # No spaces or JS punctuation: a credential, not prose or code.
    (?P<value>[^"'`\\\s;(){}\[\],]{8,})
    (?P=quote)""",
    re.IGNORECASE | re.VERBOSE,
)

PLACEHOLDER = re.compile(
    r"""^(?:your|my|example|sample|dummy|fake)[-_]
    |changeme|change[-_]me|replace[-_]?me|placeholder
    |^(?:current|new)-password$
    |^(.)\1+$          # xxxxxxxx, ********
    |^<.*>$|^\$|^%.*%$
    |^https?://[^@]*$  # a URL without embedded credentials
    |^(?:/[a-z0-9_-]+)+/?$  # a route""",
    re.IGNORECASE | re.VERBOSE,
)


def _normalize(text: str) -> str:
    return re.sub(r"[\W_]", "", text).lower()


def _looks_random(value: str) -> bool:
    classes = sum(
        bool(re.search(pattern, value))
        for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")
    )
    total = len(value)
    entropy = -sum(
        n / total * math.log2(n / total) for n in Counter(value).values()
    )
    return classes >= 2 and entropy >= 3.0


def _is_noise(name: str, keyword: str, value: str) -> bool:
    labels = {_normalize(name), _normalize(keyword)}
    return _normalize(value) in labels or bool(PLACEHOLDER.search(value))


class GenericSecretDetector(Detector):
    generic = True

    def detect(self, content: Content) -> Iterator[Finding]:
        for number, line in enumerate(content.text.splitlines(), start=1):
            for match in ASSIGNMENT.finditer(line):
                value = match["value"]
                if _is_noise(match["name"], match["keyword"], value):
                    continue
                yield Finding(
                    type="GENERIC_SECRET_ASSIGNMENT",
                    severity=Severity.HIGH,
                    confidence=(
                        Confidence.MEDIUM if _looks_random(value) else Confidence.LOW
                    ),
                    path=content.path,
                    line=number,
                    start=match.start("value"),
                    end=match.end("value"),
                    recommendation=(
                        "Confirm whether this is a real credential. If it is, "
                        "remove it from the client build and rotate it."
                    ),
                    source_url=content.source_url,
                )
