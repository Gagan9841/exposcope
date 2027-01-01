"""Extractor interface and extension contract.

Extractors retrieve and normalize content.
They must not implement secret or vulnerability detection.
"""

from abc import ABC, abstractmethod
from collections.abc import Iterator

from scanner.core.models import Content


class ExtractionError(Exception):
    """A target, or part of it, could not be read."""


class Extractor(ABC):
    @abstractmethod
    def extract(self, target: str, errors: list[str]) -> Iterator[Content]:
        """Yield content from the target.

        Raise ExtractionError if the target cannot be scanned at all. Append
        to errors for each part that had to be skipped.
        """
