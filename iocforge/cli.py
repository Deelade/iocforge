"""Command line interface for iocforge."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import extract_text
from .formats import FORMATS, format_rules_text, render
from .models import IocError, SEVERITIES, SEVERITY_RANK, TYPES
from .refang import defang, refang


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iocforge",
        description="Extract, normalize and annotate indicators of compromise (IOCs) from text.",
    )
    parser.add_argument("--version", action="version", version=f"iocforge {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    extract = subparsers.add_parser(
        "extract", help="extract indicators from a text file or stdin ('-')"
    )
    extract.add_argument("input", help="text file to read, or '-' for stdin")
    extract.add_argument(
        "--format", choices=FORMATS, default="text", help="report format (default: text)"
    )
    extract.add_argument(
        "--type",
        default="",
        help="comma-separated indicator types to include (default: all): " + ", ".join(TYPES),
    )
    extract.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    extract.add_argument(
        "-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout"
    )

    for name, help_text in (
        ("defang", "turn text, a file or stdin into defanged form (hxxp, [.], [@])"),
        ("refang", "reverse common defanging tricks (hxxp, [.], [@])"),
    ):
        command = subparsers.add_parser(name, help=help_text)
        command.add_argument("input", help="literal text, a file path, or '-' for stdin")

    subparsers.add_parser("rules", help="list all annotation rules")
    return parser


def _read_argument(value: str) -> str:
    """Read stdin for '-', a file if the value is a path, else literal text."""
    if value == "-":
        return sys.stdin.read()
    path = Path(value)
    if path.is_file():
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise IocError(f"cannot read {value}: {exc.strerror or exc}") from exc
    return value


def _read_extract_input(value: str) -> tuple[str, str]:
    """Return (text, source) for the extract command."""
    if value == "-":
        return sys.stdin.read(), "<stdin>"
    path = Path(value)
    try:
        return path.read_text(encoding="utf-8", errors="replace"), value
    except FileNotFoundError as exc:
        raise IocError(f"{value}: no such file or directory") from exc
    except IsADirectoryError as exc:
        raise IocError(f"{value}: is a directory, not a file") from exc
    except OSError as exc:
        raise IocError(f"cannot read {value}: {exc.strerror or exc}") from exc


def _parse_types(raw: str) -> tuple[str, ...] | None:
    if not raw.strip():
        return None
    wanted: list[str] = []
    for item in raw.split(","):
        name = item.strip().lower()
        if not name:
            continue
        if name not in TYPES:
            raise IocError(
                f"unknown indicator type: {name} (choose from {', '.join(TYPES)})"
            )
        if name not in wanted:
            wanted.append(name)
    return tuple(wanted) or None


def _write_output(text: str, output: str | None) -> None:
    if not output:
        sys.stdout.write(text)
        return
    try:
        Path(output).write_text(text, encoding="utf-8")
    except OSError as exc:
        raise IocError(f"cannot write {output}: {exc.strerror or exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    try:
        if args.command in ("defang", "refang"):
            text = _read_argument(args.input)
            result = defang(text) if args.command == "defang" else refang(text)
            if result and not result.endswith("\n"):
                result += "\n"
            sys.stdout.write(result)
            return 0

        if args.command == "extract":
            text, source = _read_extract_input(args.input)
            types = _parse_types(args.type)
            result = extract_text(text, source=source, types=types)
            _write_output(render(result, args.format), args.output)
            threshold = SEVERITY_RANK[args.min_severity]
            if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
                return 1
            return 0
    except IocError as exc:
        print(f"iocforge: error: {exc}", file=sys.stderr)
        return 2

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
