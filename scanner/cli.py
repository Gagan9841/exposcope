"""Exposcope command-line interface.

Keep scanning and detection logic elsewhere in the package.

Exit codes: 0 nothing above info severity, 1 findings, 2 incomplete scan or usage error.
"""

import argparse
from pathlib import Path

from scanner.core.reporter import to_json, to_text
from scanner.core.scanner import extractor_for, scan
from scanner.core.severity import Severity


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="exposcope",
        description="Scan a build directory or URL for exposed secrets.",
    )
    parser.add_argument(
        "target", help="Build directory, or a URL you are authorized to scan"
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow URL targets on private and loopback addresses",
    )
    parser.add_argument("--output", default="exposcope-report.json")
    args = parser.parse_args(argv)

    result = scan(args.target, extractor_for(args.target, args.allow_private))
    try:
        Path(args.output).write_text(to_json(result), encoding="utf-8")
    except OSError as exc:
        parser.error(f"Cannot write report: {exc}")

    print(to_text(result))
    print(f"Report saved: {args.output}")

    if not result.complete:
        return 2
    # Info findings, such as public keys, should not fail a CI job.
    return int(any(f.severity != Severity.INFO for f in result.findings))


if __name__ == "__main__":
    raise SystemExit(main())
