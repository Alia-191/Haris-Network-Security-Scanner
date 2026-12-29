"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from . import __version__, lab, nvd
from .diff import compare
from .models import SEVERITIES, ScanResult, severity_rank
from .ports import PROFILES, parse_ports
from .report import render_html
from .scanner import ScanConfig, Scanner
from .scope import ScopeError, load_scope_file, resolve_targets

_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def _log(message: str) -> None:
    print(f"[*] {message}", file=sys.stderr)


def _positive(text: str) -> int:
    value = int(text)
    if not 1 <= value <= 5000:
        raise argparse.ArgumentTypeError("must be between 1 and 5000")
    return value


def _ports(text: str) -> list[int]:
    try:
        return parse_ports(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="haris", description="Find weaknesses in networks you own or may test.")
    parser.add_argument("--version", action="version", version=f"haris {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="scan targets and write a report")
    scan.add_argument("targets", nargs="+", help="IP, CIDR (192.168.1.0/24), range (192.168.1.10-50) or hostname")
    scan.add_argument("-p", "--profile", choices=PROFILES, default="standard", help="port list (default: standard)")
    scan.add_argument("--ports", type=_ports, help="custom ports, for example 22,80,8000-8100")
    scan.add_argument("-o", "--output", type=Path, help="report folder (default: reports/<time>)")
    scan.add_argument("--scope-file", type=Path, help="networks you have written permission to test, one per line")
    scan.add_argument("--yes", action="store_true", help="confirm that you are authorized, without a question")
    scan.add_argument("--skip-discovery", action="store_true", help="scan every address, even if it looks offline")
    scan.add_argument("--no-udp", action="store_true", help="skip the SNMP check")
    scan.add_argument("--nvd", action="store_true", help="look up more CVEs online (sends only product and version)")
    scan.add_argument("--concurrency", type=_positive, default=200, help="connections at the same time (default: 200)")
    scan.add_argument("--timeout", type=float, help="seconds to wait for a port")
    scan.add_argument("--compare", type=Path, metavar="OLD.json", help="show changes since an earlier scan")
    scan.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit with code 2 if a finding is this severe or worse")

    diff = commands.add_parser("diff", help="compare two scan.json files")
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)

    commands.add_parser("lab", help="run a safe practice lab on this machine")
    return parser


def _load(path: Path) -> ScanResult:
    try:
        return ScanResult.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise ScopeError(f"cannot read {path}: {exc.strerror}") from exc
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ScopeError(f"{path} is not a Haris scan file") from exc


def _write_private(path: Path, text: str) -> None:
    """Reports describe how to attack the network, so keep them owner-only."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def _print_summary(result: ScanResult) -> None:
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    for finding in result.findings:
        tag = f"{finding.severity.upper():<8}"
        if color:
            tag = f"{_COLORS[finding.severity]}{tag}\033[0m"
        mark = "" if finding.confidence == "confirmed" else " [verify]"
        print(f"{tag} {finding.host}:{finding.port:<6} {finding.title_en} ({finding.id}){mark}")
    totals = ", ".join(f"{count} {severity}" for severity, count in result.counts().items())
    print(f"\n{len(result.hosts)} hosts. Findings: {totals}")


def _confirm(count: int) -> bool:
    if not sys.stdin.isatty():
        print("error: add --yes to confirm that you are authorized to test these targets", file=sys.stderr)
        return False
    return input(f"Do you own these {count} addresses, or have written permission to test them? [y/N] ").strip().lower() in ("y", "yes")


def _scan(args) -> int:
    networks = load_scope_file(args.scope_file) if args.scope_file else []
    targets = resolve_targets(args.targets, networks)
    previous = _load(args.compare) if args.compare else None
    loopback_only = all(t.ip.startswith("127.") or t.ip == "::1" for t in targets)
    if not (args.yes or loopback_only or _confirm(len(targets))):
        return 1
    config = ScanConfig(
        ports=args.ports or PROFILES[args.profile], concurrency=args.concurrency,
        udp=not args.no_udp, skip_discovery=args.skip_discovery, progress=_log,
    )
    if args.timeout:
        config.timeout = args.timeout
    result = asyncio.run(Scanner(config).run(targets, args.targets))
    if args.nvd:
        try:
            nvd.enrich(result, _log)
        except nvd.NvdError as exc:
            result.notes.append(str(exc))
            _log(str(exc))
    folder = args.output or Path("reports") / datetime.now().strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    _write_private(folder / "scan.json", json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    _write_private(folder / "report.html", render_html(result, compare(previous, result) if previous else None))
    _print_summary(result)
    print(f"Report: {folder / 'report.html'}")
    if args.fail_on and any(severity_rank(f.severity) <= severity_rank(args.fail_on) for f in result.findings):
        return 2
    return 0


def _diff(args) -> int:
    changes = compare(_load(args.old), _load(args.new))
    for label, findings in (
        ("NEW", changes.new), ("FIXED", changes.fixed), ("REMAINING", changes.remaining), ("NOT VERIFIED", changes.unverified),
    ):
        print(f"{label}: {len(findings)}")
        for finding in findings:
            print(f"  {finding.severity:<8} {finding.host}:{finding.port} {finding.title_en} ({finding.id})")
    return 0


def _lab() -> int:
    print(f"Practice lab on {lab.HOST}, ports {', '.join(map(str, lab.LAB))}. Press Ctrl+C to stop.")
    print("In another terminal run: python -m haris scan 127.0.0.1 --profile lab")
    asyncio.run(lab.serve_forever())
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _scan(args)
        return _diff(args) if args.command == "diff" else _lab()
    except (ScopeError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nstopped", file=sys.stderr)
        return 130
