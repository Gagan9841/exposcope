"""Exposcope command-line interface.

Keep scanning and detection logic elsewhere in the package.

Exit codes: 0 no findings, 1 findings, 2 incomplete scan or usage error.
"""

import argparse
from pathlib import Path

from scanner.core.reporter import to_json, to_text
from scanner.core.scanner import scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="exposcope",
        description="Scan a local build directory for exposed secrets.",
    )
    parser.add_argument("target", help="Local build directory")
    parser.add_argument("--output", default="exposcope-report.json")
    args = parser.parse_args(argv)

    result = scan(args.target)
    try:
        Path(args.output).write_text(to_json(result), encoding="utf-8")
    except OSError as exc:
        parser.error(f"Cannot write report: {exc}")

    print(to_text(result))
    print(f"Report saved: {args.output}")

    if not result.complete:
        return 2
    return 1 if result.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
