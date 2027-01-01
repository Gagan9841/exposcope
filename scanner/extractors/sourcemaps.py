"""Source map unpacking, shared by extractors."""

import json
from collections.abc import Iterator

from scanner.core.models import Content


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
