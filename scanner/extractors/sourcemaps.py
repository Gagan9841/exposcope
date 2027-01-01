"""Source map unpacking, shared by extractors."""

import base64
import json
import re
from collections.abc import Iterator

from scanner.core.models import Content

MAP_COMMENT = re.compile(r"(?://|/\*)[#@]\s*sourceMappingURL=([^\s*\"']+)")


def inline_source_maps(content: Content) -> Iterator[Content]:
    """Yield sources from maps embedded in a file as base64 data URLs."""
    for url in MAP_COMMENT.findall(content.text):
        header, _, payload = url.partition(",")
        if not (header.startswith("data:") and header.endswith(";base64")):
            continue
        try:
            text = base64.b64decode(payload).decode("utf-8", errors="replace")
        except ValueError:
            continue
        yield from unpack_source_map(
            Content(f"{content.path}!inline.map", text, content.source_url)
        )


def unpack_source_map(content: Content) -> Iterator[Content]:
    """Yield the original sources embedded in a source map.

    The raw map is yielded instead when there is nothing to unpack, so that
    a malformed or unusual file is still scanned.
    """
    try:
        data = json.loads(content.text)
        sources = data["sources"]
        embedded = [
            (str(name), text)
            for name, text in zip(sources, data["sourcesContent"])
            if isinstance(text, str)
        ]
    except (ValueError, KeyError, TypeError, RecursionError):
        embedded = []

    if not embedded:
        yield content
        return

    for name, text in embedded:
        yield Content(f"{content.path}!{name}", text, content.source_url)
