"""Ignore file for known false positives.

One rule per line, either a fingerprint from a report or "path:<glob>".
Blank lines and lines starting with # are skipped.

The file is only read when named on the command line. It is never picked up
from the scanned target, which could otherwise hide its own findings.
"""

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from scanner.core.models import Finding

FINGERPRINT = re.compile(r"[0-9a-f]{24}")


@dataclass(frozen=True)
class IgnoreRules:
    fingerprints: frozenset[str] = frozenset()
    path_globs: tuple[str, ...] = ()

    def matches(self, finding: Finding) -> bool:
        return finding.fingerprint in self.fingerprints or any(
            fnmatchcase(finding.path, glob) for glob in self.path_globs
        )


def load_ignore_file(path: str) -> IgnoreRules:
    """Raise ValueError for a bad line, OSError if the file cannot be read."""
    fingerprints, globs = set(), []
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    for number, raw in enumerate(lines, start=1):
        rule = raw.split(" #")[0].strip()
        if not rule or rule.startswith("#"):
            continue
        if rule.startswith("path:") and rule[5:]:
            globs.append(rule[5:])
        elif FINGERPRINT.fullmatch(rule):
            fingerprints.add(rule)
        else:
            raise ValueError(f"{path}:{number}: not a fingerprint or path: rule")
    return IgnoreRules(frozenset(fingerprints), tuple(globs))
