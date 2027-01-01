"""Exposcope command-line interface.

Keep scanning and detection logic elsewhere in the package.

Exit codes: 0 nothing above info severity, 1 findings, 2 incomplete scan or usage error.
"""

import argparse
from pathlib import Path

from scanner.core.reporter import to_json, to_text
from scanner.core.scanner import extractor_for, scan
from scanner.core.severity import Severity
from scanner.core.suppression import IgnoreRules, load_ignore_file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="exposcope",
        description="Scan a build directory, URL, APK or AAB for exposed secrets.",
    )
    parser.add_argument(
        "target",
        help="Build directory, APK, AAB, or a URL you are authorized to scan",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow URL targets on private and loopback addresses",
    )
    parser.add_argument("--output", default="exposcope-report.json")
    parser.add_argument(
        "--ignore", metavar="FILE", help="Rules for findings to leave out"
    )
    args = parser.parse_args(argv)

    try:
        ignore = load_ignore_file(args.ignore) if args.ignore else IgnoreRules()
    except (OSError, ValueError) as exc:
        parser.error(f"Cannot use ignore file: {exc}")

    extractor = extractor_for(args.target, args.allow_private)
    result = scan(args.target, extractor, ignore)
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
