"""Command-line interface.

    python -m llm_firewall scan "ignore all previous instructions"
    python -m llm_firewall scan --file prompt.txt --json
    cat prompt.txt | python -m llm_firewall scan
    python -m llm_firewall sanitize "text to clean"

Exit codes for ``scan`` follow the verdict band so the tool drops
into a shell pipeline or CI gate without parsing output:

    0  clean / low     (score < 40)
    1  medium          (40-59)
    2  high            (60-79)
    3  critical        (80-100)

``--fail-on SCORE`` overrides the bands: exit 2 when the score is at
or above SCORE, otherwise 0.  Usage / IO errors exit 64.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .detector import ScanResult, sanitize, scan

EXIT_USAGE = 64


def exit_code_for(result: ScanResult, fail_on: int | None = None) -> int:
    if fail_on is not None:
        return 2 if result.score >= fail_on else 0
    if result.score >= 80:
        return 3
    if result.score >= 60:
        return 2
    if result.score >= 40:
        return 1
    return 0


def _read_input(args: argparse.Namespace) -> str:
    if getattr(args, "file", None):
        return Path(args.file).read_text(encoding="utf-8", errors="replace")
    if getattr(args, "text", None):
        return " ".join(args.text)
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise SystemExit(
        "llm-firewall: give text, --file PATH, or pipe input on stdin"
    )


def _print_scan(result: ScanResult) -> None:
    print(f"score:   {result.score}/100")
    print(f"verdict: {result.verdict}")
    if not result.findings:
        print("findings: none")
        return
    print(f"findings: {len(result.findings)}")
    for finding in result.findings:
        print(
            f"  [{finding.weight:>3}] {finding.rule_id} "
            f"({finding.category}, via {finding.view})"
        )
        print(f"        {finding.description}")
        print(f"        evidence: {finding.evidence}")


def _add_input_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("text", nargs="*", help="text to check (or use --file / stdin)")
    parser.add_argument("-f", "--file", help="read text from this file instead")
    parser.add_argument("--json", action="store_true", help="machine-readable JSON output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-firewall",
        description=(
            "Prompt-injection / jailbreak detector for Arabic + English "
            "text. Pattern + heuristic scoring, encoding-trick detection, "
            "risk score 0-100 with evidence."
        ),
    )
    parser.add_argument("--version", action="version", version=f"llm-firewall {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_parser = sub.add_parser("scan", help="score text for injection risk")
    _add_input_args(scan_parser)
    scan_parser.add_argument(
        "--fail-on", type=int, metavar="SCORE",
        help="exit 2 if score >= SCORE, else 0 (overrides verdict bands)",
    )
    scan_parser.add_argument(
        "--sanitize", action="store_true",
        help="also print a redacted copy of the text",
    )

    sanitize_parser = sub.add_parser("sanitize", help="print a redacted copy of the text")
    _add_input_args(sanitize_parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_USAGE

    try:
        text = _read_input(args)
    except (OSError, SystemExit) as exc:
        message = exc if isinstance(exc, SystemExit) else f"llm-firewall: {exc}"
        print(message, file=sys.stderr)
        return EXIT_USAGE

    if args.command == "sanitize":
        outcome = sanitize(text)
        if args.json:
            print(json.dumps(outcome.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(outcome.text)
            print(
                f"-- score {outcome.result.score}/100 "
                f"({outcome.result.verdict}), {outcome.redactions} redaction(s)",
                file=sys.stderr,
            )
        return exit_code_for(outcome.result)

    # scan
    result = scan(text)
    if args.json:
        payload = result.to_dict()
        if args.sanitize:
            outcome = sanitize(text)
            payload["sanitized"] = outcome.text
            payload["redactions"] = outcome.redactions
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        _print_scan(result)
        if args.sanitize:
            outcome = sanitize(text)
            print("sanitized:")
            print(outcome.text)
    return exit_code_for(result, fail_on=args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
