"""Command-line interface for LogScrub."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence, TextIO

from . import __version__
from .rules import DEFAULT_RULES, ENTROPY_RULE_NAME, Rule, load_config
from .scrubber import Scrubber


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logscrub",
        description="Scrub secrets and PII from log files or live streams.",
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Log file(s) to scrub. Reads from stdin if omitted or '-'.",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write scrubbed output to FILE instead of stdout.",
    )
    parser.add_argument(
        "--mode",
        choices=["mask", "hash"],
        default="mask",
        help="Redaction mode: 'mask' ([REDACTED:rule]) or 'hash' (HMAC-SHA256). Default: mask.",
    )
    parser.add_argument(
        "--salt",
        help="Salt for --mode hash (defaults to LOGSCRUB_SALT env var or built-in salt).",
    )
    parser.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE",
        help="Disable a detection rule by name (repeatable).",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="RULE",
        help="Run only the named detection rule(s) (repeatable).",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="JSON config file with custom 'rules' and 'allowlist' patterns.",
    )
    parser.add_argument(
        "--entropy",
        action="store_true",
        help="Enable opt-in Shannon entropy check for unknown high-entropy secrets.",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Print a redaction summary table to stderr after processing.",
    )
    parser.add_argument(
        "--report-json",
        metavar="FILE",
        help="Write machine-readable redaction report as JSON to FILE.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="CI check mode: print findings to stderr, output no scrubbed logs, exit 1 if any found.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List all detection rules and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _print_rules(rules: Sequence[Rule]) -> None:
    name_w = max([len(r.name) for r in rules] + [len(ENTROPY_RULE_NAME), len("RULE")])
    cat_w = max([len(r.category) for r in rules] + [len("CATEGORY")])
    sev_w = max([len(r.severity) for r in rules] + [len("SEVERITY")])

    header = f"{'RULE':<{name_w}}  {'CATEGORY':<{cat_w}}  {'SEVERITY':<{sev_w}}  DESCRIPTION"
    print(header)
    print("-" * len(header))
    for rule in rules:
        print(
            f"{rule.name:<{name_w}}  {rule.category:<{cat_w}}  "
            f"{rule.severity:<{sev_w}}  {rule.description}"
        )
    print(
        f"{ENTROPY_RULE_NAME:<{name_w}}  {'secret':<{cat_w}}  "
        f"{'medium':<{sev_w}}  Opt-in high-entropy token detector (--entropy)"
    )


def _print_report(report: dict[str, object], stream: TextIO) -> None:
    by_rule = report.get("by_rule", {})
    by_severity = report.get("by_severity", {})
    stream.write("\nLogScrub Summary\n")
    stream.write("----------------\n")
    stream.write(f"Lines processed : {report['lines_processed']}\n")
    stream.write(f"Total findings  : {report['total_findings']}\n")
    if isinstance(by_severity, dict) and by_severity:
        sev_summary = ", ".join(
            f"{sev}={by_severity[sev]}" for sev in ("high", "medium", "low") if sev in by_severity
        )
        if sev_summary:
            stream.write(f"By severity     : {sev_summary}\n")
    if isinstance(by_rule, dict) and by_rule:
        stream.write("By rule:\n")
        rule_w = max(len(str(name)) for name in by_rule)
        for rule_name, count in sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0])):
            stream.write(f"  {rule_name:<{rule_w}}  {count}\n")


def _process_stream(
    stream: TextIO,
    source_name: str,
    scrubber: Scrubber,
    out_stream: Optional[TextIO],
    check_mode: bool,
) -> None:
    for line_no, line in enumerate(stream, start=1):
        scrubbed, findings = scrubber.scrub_line(line, line_no=line_no)
        if check_mode:
            for finding in findings:
                sys.stderr.write(
                    f"{source_name}:{finding.line_no}: {finding.rule} ({finding.severity})\n"
                )
        elif out_stream is not None:
            out_stream.write(scrubbed)
            out_stream.flush()


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the LogScrub CLI and return a POSIX exit code."""
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)

    rules = list(DEFAULT_RULES)
    allowlist = None
    if args.config:
        try:
            rules, allowlist = load_config(args.config)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"logscrub: config error: {exc}\n")
            return 2

    if args.list_rules:
        _print_rules(rules)
        return 0

    try:
        scrubber = Scrubber(
            rules=rules,
            mode=args.mode,
            salt=args.salt,
            allowlist=allowlist,
            entropy=args.entropy,
            disabled=args.disable,
            only=args.only,
        )
    except ValueError as exc:
        sys.stderr.write(f"logscrub: {exc}\n")
        return 2

    sources = args.files if args.files else ["-"]
    out_handle: Optional[TextIO] = None
    out_stream: Optional[TextIO] = None

    try:
        if not args.check:
            if args.output:
                try:
                    out_handle = open(args.output, "w", encoding="utf-8", errors="replace")
                    out_stream = out_handle
                except OSError as exc:
                    sys.stderr.write(f"logscrub: cannot open output {args.output}: {exc}\n")
                    return 2
            else:
                out_stream = sys.stdout

        for src in sources:
            if src == "-":
                _process_stream(sys.stdin, "<stdin>", scrubber, out_stream, args.check)
            else:
                path = Path(src)
                try:
                    with path.open("r", encoding="utf-8", errors="replace") as handle:
                        _process_stream(handle, str(src), scrubber, out_stream, args.check)
                except OSError as exc:
                    sys.stderr.write(f"logscrub: {src}: {exc}\n")
                    return 2
    finally:
        if out_handle is not None:
            out_handle.close()

    report = scrubber.report()

    if args.report:
        _print_report(report, sys.stderr)

    if args.report_json:
        try:
            Path(args.report_json).write_text(
                json.dumps(report, indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            sys.stderr.write(f"logscrub: cannot write JSON report {args.report_json}: {exc}\n")
            return 2

    if args.check:
        return 1 if report["total_findings"] > 0 else 0
    return 0
