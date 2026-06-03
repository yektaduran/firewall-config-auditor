#!/usr/bin/env python3
"""firewall-config-auditor — CLI entry point.

Parse a firewall config export, run the hygiene checks, print a report, and
exit non-zero when findings at or above --min-severity are present (so it can
gate a CI pipeline).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from auditor import render, run_all_checks
from auditor.models import Severity
from auditor.parsers import get_parser

EXIT_OK = 0
EXIT_FINDINGS = 2
EXIT_ERROR = 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="audit.py",
        description="Audit firewall config exports for risky rules and hygiene issues.",
    )
    p.add_argument("--vendor", required=True, choices=["panos", "fortigate"],
                   help="Configuration vendor/format.")
    p.add_argument("--input", required=True, help="Path to the config export.")
    p.add_argument("--format", default="terminal",
                   choices=["terminal", "markdown", "json"],
                   help="Output format (default: terminal).")
    p.add_argument("--output", help="Write report to a file instead of stdout.")
    p.add_argument("--min-severity", default="info",
                   choices=["info", "medium", "high", "critical"],
                   help="Only report findings at or above this severity (default: info).")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"error: input file not found: {input_path}", file=sys.stderr)
        return EXIT_ERROR

    try:
        policy = get_parser(args.vendor)(str(input_path))
    except Exception as exc:                       # parsing/IO errors -> exit 1
        print(f"error: failed to parse {input_path}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    threshold = Severity.from_name(args.min_severity)
    findings = [f for f in run_all_checks(policy) if f.severity >= threshold]

    report = render(args.format, policy, findings, input_path.name)

    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(report + "\n", encoding="utf-8")
        print(f"Report written to {args.output} ({len(findings)} findings).")
    else:
        print(report)

    return EXIT_FINDINGS if findings else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
