"""Every registered detector must provide what the engine relies on."""

import pytest

from scanner.core.models import Content
from scanner.detectors import DETECTORS


@pytest.mark.parametrize("detector_class", DETECTORS)
def test_detector_contract(detector_class):
    detector = detector_class()
    assert isinstance(detector.generic, bool)
    assert list(detector.detect(Content("empty.js", ""))) == []
