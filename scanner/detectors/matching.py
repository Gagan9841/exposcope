"""Shared helper for detectors that match a token format."""

import re
from collections.abc import Iterator


def find_tokens(
    text: str, pattern: re.Pattern[str]
) -> Iterator[tuple[int, re.Match[str]]]:
    """Yield (line number, match) for every match, line by line."""
    for number, line in enumerate(text.splitlines(), start=1):
        for match in pattern.finditer(line):
            yield number, match
