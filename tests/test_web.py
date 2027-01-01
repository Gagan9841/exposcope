"""Tests for the web extractor, run against a local HTTP server."""

import base64
import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scanner.core.scanner import scan
from scanner.extractors.web import WebExtractor

# Synthetic values, split so that other secret scanners ignore this file.
KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


@pytest.fixture
def serve():
    """Serve {path: body} or {path: (status, headers, body)}."""
    servers = []

    def start(routes):
        requested = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requested.append(self.path)
                route = routes.get(self.path, (404, {}, ""))
                if isinstance(route, str):
                    route = (200, {}, route)
                status, headers, body = route
                body = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/", requested

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def run(url, **options):
    return scan(url, WebExtractor(allow_private=True, **options))


def script(src):
    return f'<script src="{src}"></script>'


def test_follows_lazy_chunks_and_source_maps(serve):
    source_map = {"sources": ["src/a.ts"], "sourcesContent": [f'k="{KEY}"']}
    url, requested = serve(
        {
            "/": script("/assets/main.js") + '<a href="/other">x</a>',
            "/assets/main.js": 'import("./lazy.js");d=["assets/vite.js"]',
            "/assets/lazy.js": f'k="{KEY}"\n//# sourceMappingURL=lazy.js.map',
            "/assets/lazy.js.map": json.dumps(source_map),
            "/assets/vite.js": f'k="{KEY}"',
        }
    )

    result = run(url)

    assert sorted(f.path for f in result.findings) == [
        "assets/lazy.js",
        "assets/lazy.js.map!src/a.ts",
        "assets/vite.js",
    ]
    assert result.complete
    assert "/other" not in requested


def test_inline_source_map(serve):
    source_map = {"sources": ["a.ts"], "sourcesContent": [f'k="{KEY}"']}
    data = base64.b64encode(json.dumps(source_map).encode()).decode()
    comment = f"//# sourceMappingURL=data:application/json;base64,{data}"
    url, _ = serve({"/": script("a.js"), "/a.js": comment})

    assert [f.path for f in run(url).findings] == ["a.js!inline.map!a.ts"]


def test_compressed_response(serve):
    body = gzip.compress(f'k="{KEY}"'.encode())
    url, _ = serve(
        {"/": script("a.js"), "/a.js": (200, {"Content-Encoding": "gzip"}, body)}
    )
    assert len(run(url).findings) == 1


def test_missing_guesses_are_ignored_but_missing_assets_are_not(serve):
    url, _ = serve({"/": script("a.js"), "/a.js": 'x="react.js"'})
    assert run(url).complete

    url, _ = serve({"/": script("gone.js")})
    assert not run(url).complete


def test_other_hosts_are_listed_and_not_requested(serve):
    other, requested = serve({"/cdn.js": f'k="{KEY}"'})
    other = other.replace("127.0.0.1", "localhost")
    url, _ = serve({"/": script(other + "cdn.js")})

    result = run(url)

    assert requested == []
    assert result.skipped == [f"{other}cdn.js (other host)"]


def test_redirect_to_another_host_is_refused(serve):
    other, requested = serve({"/": "hello"})
    other = other.replace("127.0.0.1", "localhost")
    url, _ = serve({"/": (302, {"Location": other}, "")})

    result = run(url)

    assert requested == []
    assert "Redirect leaves" in result.errors[0]
    assert not result.complete


def test_private_addresses_are_refused_by_default(serve):
    url, requested = serve({"/": "hello"})
    result = scan(url)
    assert requested == []
    assert "--allow-private" in result.errors[0]


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/",
        "http://0.0.0.0/",
    ],
)
def test_metadata_addresses_are_refused_even_with_allow_private(url):
    assert "Refusing to connect" in run(url).errors[0]


@pytest.mark.parametrize(
    "options",
    [{"max_file_bytes": 60}, {"max_total_bytes": 10}, {"max_requests": 1}],
)
def test_limits_make_the_scan_incomplete(serve, options):
    url, _ = serve({"/": script("a.js"), "/a.js": "x" * 100})
    assert not run(url, **options).complete


def test_truncated_download_makes_the_scan_incomplete(serve):
    url, _ = serve(
        {"/": script("a.js"), "/a.js": (200, {"Content-Length": "500"}, "x")}
    )
    assert "Incomplete response" in run(url).errors[0]
