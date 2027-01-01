"""Scan result reporting and serialization.

Reporting must never expose actual credentials.
"""

import json
from collections import Counter

from scanner.core.models import Finding, ScanResult


def _entry(number: int, finding: Finding) -> dict:
    return {
        "id": f"finding-{number:04d}",
        "type": finding.type,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "status": "unverified",
        "location": {
            "file": finding.path,
            "line": finding.line,
            "column": finding.start + 1,
            "source_url": finding.source_url,
        },
        "evidence": {"value": "[REDACTED]", "fingerprint": finding.fingerprint},
        "endpoint": finding.endpoint,
        "recommendation": finding.recommendation,
    }


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "target": result.target,
            "complete": result.complete,
            "files_scanned": result.files_scanned,
            "errors": result.errors,
            "skipped": result.skipped,
            "suppressed": result.suppressed,
            "summary": Counter(f.severity.value for f in result.findings),
            "findings": [_entry(n, f) for n, f in enumerate(result.findings, 1)],
        },
        indent=2,
    )


def to_text(result: ScanResult) -> str:
    lines = [f"Files scanned: {result.files_scanned}"]
    lines += [f"[ERROR] {error}" for error in result.errors]
    lines += [
        f"[{f.severity.value.upper()}] {f.type} "
        f"(confidence: {f.confidence.value}) {f.path}:{f.line}:{f.start + 1}"
        + (f" {f.endpoint}" if f.endpoint else "")
        for f in result.findings
    ]
    if result.suppressed:
        lines.append(f"Ignored by rules: {result.suppressed}")
    if result.skipped:
        shown = ", ".join(result.skipped[:5])
        more = len(result.skipped) - 5
        if more > 0:
            shown += f" and {more} more (see report)"
        lines.append(f"Not scanned: {shown}")
    lines.append(f"Potential findings: {len(result.findings)}")
    if not result.complete:
        lines.append("Scan incomplete: do not treat this target as clean.")
    return "\n".join(lines)
