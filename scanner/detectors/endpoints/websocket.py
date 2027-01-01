"""Public WebSocket endpoint detector."""

from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Severity
from scanner.detectors.endpoints.urls import endpoint_finding, find_urls


class WebSocketDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for url in find_urls(content):
            if url.kind != "public" or url.scheme not in ("ws", "wss"):
                continue
            secure = url.scheme == "wss"
            yield endpoint_finding(
                content,
                url,
                "WEBSOCKET_ENDPOINT" if secure else "INSECURE_WEBSOCKET",
                Severity.INFO if secure else Severity.LOW,
                "Check authentication and origin validation, and use wss.",
            )
