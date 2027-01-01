"""Tests for endpoint and infrastructure detectors.

Verify API URL, WebSocket, internal hostname,
and endpoint classification behavior.

Include valid examples, invalid inputs, and false positives.
"""

import pytest

from scanner.core.scanner import scan


def run(tmp_path, text):
    (tmp_path / "a.js").write_text(text)
    return [
        (f.type, f.endpoint)
        for f in scan(str(tmp_path)).findings
        if f.endpoint is not None
    ]


@pytest.mark.parametrize(
    "url,kind",
    [
        ("http://localhost:3000/x", "LOOPBACK_URL"),
        ("http://10.1.2.3/admin", "INTERNAL_HOST"),
        ("http://[fd00::1]/x", "INTERNAL_HOST"),
        ("https://db.corp/x", "INTERNAL_HOST"),
        ("http://backend:8080", "INTERNAL_HOST"),
        ("https://staging.acme.io/x", "NON_PRODUCTION_HOST"),
        ("https://api-dev.acme.io", "NON_PRODUCTION_HOST"),
        ("https://api.acme.io/users", "API_ENDPOINT"),
        ("https://acme.io/graphql", "API_ENDPOINT"),
        ("wss://live.acme.io/socket", "WEBSOCKET_ENDPOINT"),
        ("ws://live.acme.io/socket", "INSECURE_WEBSOCKET"),
    ],
)
def test_classification(tmp_path, url, kind):
    assert run(tmp_path, f'x="{url}"') == [(kind, url)]


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost",
        "http://www.w3.org/2000/svg",
        "https://staging.example.com/api",
        "https://dev.to/someone",
        "https://reactjs.org/docs/error-decoder.html",
        "http://a",
        "http://[",
        "http://x:999999/",
    ],
)
def test_ordinary_urls_are_ignored(tmp_path, url):
    assert run(tmp_path, f'x="{url}"') == []


def test_secrets_are_removed_from_endpoints(tmp_path):
    token = "a1B2c3D4e5F6g7H8"
    url = f"https://user:hunter22@api.acme.io/hook/{token}?key={token}"
    assert run(tmp_path, f'x="{url}"') == [
        ("API_ENDPOINT", "https://api.acme.io/hook/***")
    ]


def test_repeated_endpoint_is_listed_once(tmp_path):
    (tmp_path / "b.js").write_text('y="https://api.acme.io"')
    assert len(run(tmp_path, 'x="https://api.acme.io"')) == 1


def test_endpoint_does_not_hide_a_secret(tmp_path):
    (tmp_path / "a.js").write_text('secret="https://u:Zq8vN2xL@dev.acme.io/x"')
    types = {f.type for f in scan(str(tmp_path)).findings}
    assert types == {"NON_PRODUCTION_HOST", "GENERIC_SECRET_ASSIGNMENT"}
