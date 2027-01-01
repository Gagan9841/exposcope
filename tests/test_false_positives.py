"""Regression tests for false-positive detection.

Verify that ordinary application content, documentation,
UI labels, placeholders, and non-secret configuration
do not produce misleading security findings.

Add a regression test whenever a false positive is fixed.
"""

import pytest

from scanner.core.models import Content
from scanner.detectors.secrets.aws import AwsDetector
from scanner.detectors.secrets.generic import GenericSecretDetector


@pytest.mark.parametrize(
    "text",
    [
        'password: "Password"',
        'confirmPassword: "Password"',
        'apiKey: "your-api-key"',
        'secret: "example-secret"',
        'password: "xxxxxxxxxxxx"',
        'autocompletePassword: "current-password"',
        'resetPassword: "/auth/reset-password"',
        'apiKeyDocs: "https://example.com/keys"',
        'throw"Invalid password: "+x+"more text"',
        "apiKey: process.env.API_KEY",
        'if (password == "abcdefgh1234")',
    ],
)
def test_not_a_generic_secret(text):
    assert list(GenericSecretDetector().detect(Content("a.js", text))) == []


def test_aws_documentation_key_is_ignored():
    text = "AKIA" + "IOSFODNN7EXAMPLE"
    assert list(AwsDetector().detect(Content("a.js", text))) == []
