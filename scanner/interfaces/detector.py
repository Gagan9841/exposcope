"""Detector interface and extension contract."""

from collections.abc import Iterator
from typing import Protocol

from scanner.core.models import Content, Finding


class Detector(Protocol):
    """What the engine needs from a detector. No base class is required.

    A generic detector is a fallback: the engine drops its findings when a
    specific detector already matched the same text.
    """

    generic: bool

    def detect(self, content: Content) -> Iterator[Finding]:
        """Yield findings. Never store or log the matched value."""
        ...
