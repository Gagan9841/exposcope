"""Stable identifiers for findings, used to suppress known ones.

A fingerprint is derived from the matched value, so it is slow on purpose:
that makes guessing a weak password from a report far more expensive. It does
not make it impossible, so treat reports as confidential.
"""

import hashlib
from functools import lru_cache


@lru_cache(maxsize=4096)
def fingerprint(kind: str, value: str) -> str:
    digest = hashlib.scrypt(
        f"{kind}\0{value}".encode("utf-8", errors="replace"),
        salt=b"exposcope-fingerprint-v1",
        n=2**12,
        r=8,
        p=1,
        dklen=12,
    )
    return digest.hex()
