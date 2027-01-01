"""Extractor interface and extension contract.

Extractors retrieve and normalize content.
They must not implement secret or vulnerability detection.
"""

from collections.abc import Iterator
from typing import Protocol

from scanner.core.models import Content


class ExtractionError(Exception):
    """A target, or part of it, could not be read."""


class Extractor(Protocol):
    def extract(
        self, target: str, errors: list[str], skipped: list[str]
    ) -> Iterator[Content]:
        """Yield content from the target.

        Raise ExtractionError if the target cannot be scanned at all. Append
        to errors for each part that should have been read and was not, and to
        skipped for each part that is out of scope by design.
        """
        ...
