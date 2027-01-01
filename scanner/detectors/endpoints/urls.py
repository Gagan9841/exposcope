"""Shared URL parsing and classification for endpoint detectors."""

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity
from scanner.detectors.matching import find_tokens

URL = re.compile(
    r"""\b(?:https?|wss?)://
    (?:[^\s"'`\\<>()\[\]{},;|^/@]{0,200}@)?
    (?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+)
    (?::\d{1,5})?
    (?:[/?#][^\s"'`\\<>()\[\]{},;|^]{0,500})?""",
    re.VERBOSE,
)
INTERNAL_SUFFIXES = (".local", ".internal", ".corp", ".lan", ".intranet", ".home.arpa")
NON_PRODUCTION = {"dev", "staging", "stage", "qa", "uat", "test", "preprod"}
# Documentation and XML namespace hosts.
IGNORED_HOSTS = (
    "example.com",
    "example.org",
    "example.net",
    "w3.org",
    "schemas.android.com",
    "ns.adobe.com",
)


@dataclass(frozen=True)
class Url:
    line: int
    start: int
    end: int
    scheme: str
    host: str
    path: str
    safe: str  # without credentials, query, fragment or token-like segments
    kind: str  # "loopback", "internal", "non-production" or "public"


def _mask(segment: str) -> str:
    """Hide path segments that look like tokens, as in webhook URLs."""
    if (
        len(segment) >= 16
        and re.search(r"\d", segment)
        and re.search("[A-Za-z]", segment)
    ):
        return "***"
    return segment


def _classify(host: str, port: int | None, path: str) -> str | None:
    """Return the kind of host, or None if it is not worth reporting."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if host == "localhost" or (ip and (ip.is_loopback or ip.is_unspecified)):
        # Libraries use a bare http://localhost as a URL parsing base.
        return "loopback" if port or path.strip("/") else None
    if ip:
        return "internal" if ip.is_private else "public"
    if any(host == h or host.endswith("." + h) for h in IGNORED_HOSTS):
        return None
    if host.endswith(INTERNAL_SUFFIXES):
        return "internal"
    labels = host.split(".")
    if len(labels) == 1:
        return "internal" if port else None
    # The last two labels are the registered domain, so dev.to is not "dev".
    if any(NON_PRODUCTION & set(label.split("-")) for label in labels[:-2]):
        return "non-production"
    return "public"


def find_urls(content: Content) -> Iterator[Url]:
    for number, match in find_tokens(content.text, URL):
        text = match.group().rstrip(".:$&?=#")
        try:
            parts = urlsplit(text)
            host, port = parts.hostname, parts.port
        except ValueError:
            continue
        if not host:
            continue
        kind = _classify(host, port, parts.path)
        if kind is None:
            continue
        netloc = f"[{host}]" if ":" in host else host
        if port:
            netloc += f":{port}"
        path = "/".join(_mask(segment) for segment in parts.path.split("/"))
        yield Url(
            line=number,
            start=match.start(),
            end=match.start() + len(text),
            scheme=parts.scheme,
            host=host,
            path=parts.path,
            safe=f"{parts.scheme}://{netloc}{path}",
            kind=kind,
        )


def endpoint_finding(
    content: Content, url: Url, kind: str, severity: Severity, advice: str
) -> Finding:
    return Finding(
        type=kind,
        severity=severity,
        confidence=Confidence.MEDIUM,
        path=content.path,
        line=url.line,
        start=url.start,
        end=url.end,
        recommendation=advice,
        source_url=content.source_url,
        endpoint=url.safe,
    )
