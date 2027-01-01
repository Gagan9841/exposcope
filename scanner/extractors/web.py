"""Web application asset extractor.

Starts at one page and fetches the assets it loads, including lazy-loaded
chunks and source maps. Only the starting host is requested. Links to other
pages are not followed.

Only scan targets that are owned or explicitly authorized.
"""

import re
from collections import deque
from collections.abc import Iterator
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

from scanner.core.models import Content
from scanner.extractors import http
from scanner.extractors.sourcemaps import (
    MAP_COMMENT,
    inline_source_maps,
    unpack_source_map,
)
from scanner.interfaces.extractor import ExtractionError

MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_REQUESTS = 1000
MAX_REDIRECTS = 5

LINK_RELS = {"modulepreload", "preload", "prefetch", "stylesheet", "manifest"}
# A quoted file name inside a script, such as a lazy-loaded chunk.
QUOTED_ASSET = re.compile(r"""["'`]([\w./~@-]{1,200}\.(?:js|mjs|cjs|css|json))["'`]""")


class _AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls: list[str] = []
        self.base: str | None = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "script" and attributes.get("src"):
            self.urls.append(attributes["src"])
        elif tag == "link" and attributes.get("href"):
            if LINK_RELS & set((attributes.get("rel") or "").lower().split()):
                self.urls.append(attributes["href"])
        elif tag == "base" and self.base is None:
            self.base = attributes.get("href")


def _join(base: str, reference: str) -> str | None:
    """Resolve a reference, or None if it is not a usable http(s) URL."""
    try:
        url = urldefrag(urljoin(base, reference.strip())).url
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError for a malformed port
    except ValueError:
        return None
    return url if parts.scheme in {"http", "https"} else None


def _guess(asset_url: str, page_url: str, reference: str) -> str | None:
    """Resolve a file name found in a script the way bundlers write them."""
    if reference.startswith("/"):
        return _join(asset_url, reference)
    # Next.js manifests are relative to the /_next/ directory.
    if reference.startswith("static/") and "/_next/" in asset_url:
        return _join(asset_url.split("/_next/")[0] + "/_next/", reference)
    # Vite lists chunks as "assets/x.js", relative to the site root.
    if reference.startswith(("./", "../")) or "/" not in reference:
        return _join(asset_url, reference)
    return _join(page_url, "/" + reference)


class WebExtractor:
    def __init__(
        self,
        allow_private: bool = False,
        max_file_bytes: int = MAX_FILE_BYTES,
        max_total_bytes: int = MAX_TOTAL_BYTES,
        max_requests: int = MAX_REQUESTS,
    ):
        self.allow_private = allow_private
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.max_requests = max_requests

    def extract(
        self, target: str, errors: list[str], skipped: list[str]
    ) -> Iterator[Content]:
        start = urlsplit(target)
        if start.username or start.password:
            raise ExtractionError("Remove the credentials from the target URL")
        self._host = start.hostname
        self._ports = {start.port} if start.port else {None, 80, 443}
        self._requests = 0
        self._bytes = 0

        url, response = self._fetch(target)
        if response.status != 200:
            raise ExtractionError(f"HTTP {response.status}: {url}")

        page_url = url
        # (url, guessed). Guessed names may well not exist.
        queue: deque[tuple[str, bool]] = deque()
        seen = {target, url}

        def add(candidate: str | None, guessed: bool) -> None:
            if candidate is None or candidate in seen:
                return
            seen.add(candidate)
            if self._in_scope(candidate):
                queue.append((candidate, guessed))
            elif not guessed:
                skipped.append(f"{candidate} (other host)")

        text = response.body.decode("utf-8", errors="replace")
        parser = _AssetParser()
        parser.feed(text)
        page_base = _join(page_url, parser.base or "") or page_url
        for reference in parser.urls:
            add(_join(page_base, reference), guessed=False)
        # Inline scripts can name chunks too.
        for reference in QUOTED_ASSET.findall(text):
            add(_guess(page_base, page_url, reference), guessed=True)
        yield from self._contents(page_url, text)

        while queue:
            asset_url, guessed = queue.popleft()
            if self._requests >= self.max_requests:
                errors.append(f"Stopped at the limit of {self.max_requests} requests")
                return
            if self._bytes >= self.max_total_bytes:
                errors.append("Stopped at the total download limit")
                return
            try:
                final_url, response = self._fetch(asset_url)
            except ExtractionError as exc:
                errors.append(str(exc))
                continue
            if guessed and (
                response.status in (403, 404)
                # Single-page apps answer unknown paths with the HTML page.
                or response.content_type == "text/html"
            ):
                continue
            if response.status != 200:
                errors.append(f"HTTP {response.status}: {asset_url}")
                continue

            text = response.body.decode("utf-8", errors="replace")
            for reference in MAP_COMMENT.findall(text):
                if not reference.startswith("data:"):
                    add(_join(final_url, reference), guessed=False)
            if urlsplit(final_url).path.endswith((".js", ".mjs", ".cjs", ".json")):
                for reference in QUOTED_ASSET.findall(text):
                    add(_guess(final_url, page_url, reference), guessed=True)
            yield from self._contents(final_url, text)

    def _contents(self, url: str, text: str) -> Iterator[Content]:
        parts = urlsplit(url)
        name = parts.path.lstrip("/") or "index.html"
        if name.endswith("/"):
            name += "index.html"
        if parts.query:
            name += "?" + parts.query
        content = Content(name.replace("!", "%21"), text, url)
        if parts.path.endswith(".map"):
            yield from unpack_source_map(content)
        else:
            yield content
            yield from inline_source_maps(content)

    def _in_scope(self, url: str) -> bool:
        parts = urlsplit(url)
        return parts.hostname == self._host and parts.port in self._ports

    def _fetch(self, url: str) -> tuple[str, http.Response]:
        """Fetch a URL, following redirects only within the starting host."""
        for _ in range(MAX_REDIRECTS + 1):
            self._requests += 1
            response = http.get(
                url, max_bytes=self.max_file_bytes, allow_private=self.allow_private
            )
            self._bytes += len(response.body)
            if response.status not in (301, 302, 303, 307, 308):
                return url, response
            location = _join(url, response.location or "")
            if location is None or not self._in_scope(location):
                raise ExtractionError(
                    f"Redirect leaves the target host: {url} -> {response.location}. "
                    "Scan that URL directly if you are authorized to."
                )
            url = location
        raise ExtractionError(f"Too many redirects: {url}")
