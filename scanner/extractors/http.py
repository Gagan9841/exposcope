"""A small HTTP client for scanning URLs that may be hostile.

Redirects are not followed automatically, every connection goes to an address
that was checked first, and responses are limited in size and time.
"""

import http.client
import ipaddress
import socket
import ssl
import time
import zlib
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from scanner.interfaces.extractor import ExtractionError

USER_AGENT = "Exposcope/0.1 (security audit)"


@dataclass(frozen=True)
class Response:
    status: int
    content_type: str
    location: str | None
    body: bytes


def _check_address(address: str, allow_private: bool) -> None:
    ip = ipaddress.ip_address(address.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    # Link-local includes cloud metadata services, so it is never allowed.
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ExtractionError(f"Refusing to connect to {ip}")
    if not ip.is_global and not allow_private:
        raise ExtractionError(
            f"Refusing to connect to non-public address {ip} "
            "(use --allow-private for your own internal hosts)"
        )


def _connect(host: str, port: int, timeout: float, allow_private: bool):
    """Resolve once, check every address, then connect to a checked one.

    Connecting to the checked address, not the name, prevents DNS rebinding.
    """
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for info in infos:
        _check_address(info[4][0], allow_private)
    error: OSError = OSError(f"No address for {host}")
    for info in infos:
        try:
            return socket.create_connection(info[4][:2], timeout)
        except OSError as exc:
            error = exc
    raise error


def get(
    url: str,
    *,
    max_bytes: int,
    allow_private: bool = False,
    timeout: float = 15,
    deadline: float = 60,
) -> Response:
    """Fetch one URL. Raise ExtractionError for any failure or limit."""
    started = time.monotonic()
    connection = None
    try:
        parts = urlsplit(url)
        host, secure = parts.hostname, parts.scheme == "https"
        if parts.scheme not in {"http", "https"} or not host:
            raise ExtractionError(f"Not an http(s) URL: {url}")
        port = parts.port or (443 if secure else 80)

        connection_class = (
            http.client.HTTPSConnection if secure else http.client.HTTPConnection
        )
        connection = connection_class(host, port, timeout=timeout)
        sock = _connect(host, port, timeout, allow_private)
        if secure:
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=host)
        connection.sock = sock

        path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parts.query:
            path += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=-._~?")
        connection.request(
            "GET",
            path,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
        )
        response = connection.getresponse()

        body = bytearray()
        # read1 returns as data arrives, so a slow server cannot hold the
        # deadline check off by trickling bytes.
        while chunk := response.read1(65536):
            body += chunk
            if len(body) > max_bytes:
                raise ExtractionError(f"Over size limit: {url}")
            if time.monotonic() - started > deadline:
                raise ExtractionError(f"Took too long: {url}")
        # read1 does not report a connection that closed early.
        if response.length:
            raise ExtractionError(f"Incomplete response: {url}")

        return Response(
            status=response.status,
            content_type=response.headers.get_content_type(),
            location=response.headers.get("Location"),
            body=_decompress(
                bytes(body), response.headers.get("Content-Encoding"), max_bytes, url
            ),
        )
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise ExtractionError(f"Failed to fetch {url}: {exc}") from exc
    finally:
        if connection:
            connection.close()


def _decompress(body: bytes, encoding: str | None, limit: int, url: str) -> bytes:
    """Handle servers that compress even when asked not to."""
    if encoding in (None, "", "identity"):
        return body
    if encoding not in ("gzip", "deflate"):
        raise ExtractionError(f"Unsupported encoding {encoding}: {url}")
    try:
        # wbits 47 accepts both gzip and zlib headers.
        data = zlib.decompressobj(47).decompress(body, limit + 1)
    except zlib.error as exc:
        raise ExtractionError(f"Bad compressed response: {url}") from exc
    if len(data) > limit:
        raise ExtractionError(f"Over size limit: {url}")
    return data
