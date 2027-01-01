"""Regression tests for false-positive detection.

Verify that ordinary application content, documentation,
UI labels, placeholders, and non-secret configuration
do not produce misleading security findings.

Add a regression test whenever a false positive is fixed.
"""

import pytest

from scanner.core.models import Content
from scanner.core.scanner import scan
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


@pytest.mark.parametrize(
    "text",
    [
        "pk_live_" + "a1B2c3D4e5" * 3,
        "sk_test_" + "x" * 24,
        "ghp_" + "x" * 36,
        "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20,
        'apiKey: "pk_live_' + "a1B2c3D4e5" * 3 + '"',
    ],
)
def test_public_or_fake_tokens_are_ignored(tmp_path, text):
    (tmp_path / "a.js").write_text(text)
    assert scan(str(tmp_path)).findings == []
