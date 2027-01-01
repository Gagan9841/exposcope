"""Detector interface and extension contract."""

from abc import ABC, abstractmethod
from collections.abc import Iterator

from scanner.core.models import Content, Finding


class Detector(ABC):
    """Base class for every detector.

    A generic detector is a fallback: the engine drops its findings when a
    specific detector already matched the same text.
    """

    generic: bool = False

    @abstractmethod
    def detect(self, content: Content) -> Iterator[Finding]:
        """Yield findings. Never store or log the matched value."""
