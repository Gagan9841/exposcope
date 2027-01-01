"""JSON Web Token (JWT) detector.

Decodes the token to tell public keys from privileged ones. The signature is
not verified, so nothing here establishes that a token is valid.
"""

import base64
import json
import re
import time
from collections.abc import Iterator

from scanner.core.models import Content, Finding
from scanner.core.severity import Confidence, Severity
from scanner.detectors.matching import find_tokens

TOKEN = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


def _decode(segment: str) -> dict | None:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _classify(claims: dict) -> tuple[str, Severity, Confidence, str]:
    role = claims.get("role")
    if role == "service_role":
        return (
            "SUPABASE_SERVICE_ROLE_KEY",
            Severity.CRITICAL,
            Confidence.HIGH,
            (
                "This key bypasses row level security. Rotate it now and keep "
                "it on the server."
            ),
        )
    if role == "anon" and str(claims.get("iss", "")).startswith("supabase"):
        return (
            "SUPABASE_ANON_KEY",
            Severity.INFO,
            Confidence.HIGH,
            (
                "Public by design. Check that row level security is enabled "
                "on every exposed table."
            ),
        )
    expires = claims.get("exp")
    if isinstance(expires, (int, float)) and expires < time.time():
        return (
            "EXPIRED_JWT",
            Severity.LOW,
            Confidence.HIGH,
            "Remove the token from the build.",
        )
    return (
        "JWT",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "Check what this token grants. If it is a real credential, revoke it.",
    )


class JwtDetector:
    generic = False

    def detect(self, content: Content) -> Iterator[Finding]:
        for number, match in find_tokens(content.text, TOKEN):
            header, payload, _ = match.group().split(".")
            claims = _decode(payload)
            if _decode(header) is None or claims is None:
                continue
            kind, severity, confidence, recommendation = _classify(claims)
            yield Finding(
                type=kind,
                severity=severity,
                confidence=confidence,
                path=content.path,
                line=number,
                start=match.start(),
                end=match.end(),
                recommendation=recommendation,
                source_url=content.source_url,
            )
