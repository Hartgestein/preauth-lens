"""CLI entrypoint for preauth-lens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from ._version import VERSION
from .diff import diff_targets
from .reporters import (
    format_diff_terminal,
    format_scan_terminal,
    render_html_report,
    render_sarif_report,
)
from .scanner import scan_target
from .utils import load_config

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="preauth-lens",
        description="Offline SPA OPSEC auditor and noise-free semantic JS diff CLI.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser(
        "scan",
        help="Run a pre-auth OPSEC audit on a local file or dist/ build directory.",
    )
    scan_p.add_argument("target", help="Local file or dist/ directory path to audit")
    scan_p.add_argument(
        "--json",
        dest="json_out",
        metavar="PATH",
        help="Write JSON output to PATH (use '-' for stdout)",
    )
    scan_p.add_argument(
        "--html",
        dest="html_out",
        metavar="PATH",
        help="Write self-contained, zero-CDN interactive HTML report to PATH",
    )
    scan_p.add_argument(
        "--sarif",
        dest="sarif_out",
        metavar="PATH",
        help="Write SARIF 2.1.0 report to PATH (compatible with GitHub Code Scanning)",
    )
    scan_p.add_argument(
        "--fail-above",
        type=int,
        metavar="SCORE",
        help="Exit with code 2 if the OPSEC risk score exceeds SCORE (0-100)",
    )
    scan_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files matching GLOB pattern (repeatable, e.g. --exclude '*vendor*')",
    )
    scan_p.add_argument(
        "--config",
        dest="config_path",
        metavar="PATH",
        help="Optional JSON config file for custom roles, flags, CLI tokens, and public endpoint allowlists",
    )

    diff_p = subparsers.add_parser(
        "diff",
        help="Compute a noise-free semantic diff between two local files or dist/ builds.",
    )
    diff_p.add_argument("old_target", help="Baseline (v1) file or dist/ directory path")
    diff_p.add_argument("new_target", help="Target (v2) file or dist/ directory path")
    diff_p.add_argument(
        "--json",
        dest="json_out",
        metavar="PATH",
        help="Write JSON output to PATH (use '-' for stdout)",
    )
    diff_p.add_argument(
        "--html",
        dest="html_out",
        metavar="PATH",
        help="Write self-contained, zero-CDN interactive HTML report to PATH",
    )
    diff_p.add_argument(
        "--sarif",
        dest="sarif_out",
        metavar="PATH",
        help="Write SARIF 2.1.0 report of newly introduced findings to PATH",
    )
    diff_p.add_argument(
        "--fail-above",
        type=int,
        metavar="SCORE",
        help="Exit with code 2 if the new build's OPSEC risk score exceeds SCORE (0-100)",
    )
    diff_p.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if risk score increased or new secrets/infra/source-map leaks were introduced",
    )
    diff_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files matching GLOB pattern (repeatable, e.g. --exclude '*vendor*')",
    )
    diff_p.add_argument(
        "--config",
        dest="config_path",
        metavar="PATH",
        help="Optional JSON config file for custom roles, flags, CLI tokens, and public endpoint allowlists",
    )

    return parser


def has_diff_regression(result: dict[str, Any]) -> bool:
    """Return True if a semantic diff increased OPSEC risk or introduced new high-signal leaks."""
    if result["risk"]["score_delta"] > 0:
        return True
    d = result["diff"]
    if any(sec.get("severity") != "info" for sec in d["secrets"]["added"]):
        return True
    if d["source_maps"]["added"]:
        return True
    if any(d["infra_leaks"][k]["added"] for k in ("sql_db", "cli_ops", "internal_net")):
        return True
    return False


def emit_outputs(
    result: dict[str, Any],
    formatter: Any,
    json_out: str | None,
    html_out: str | None,
    sarif_out: str | None = None,
) -> None:
    if html_out:
        html_path = Path(html_out)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(render_html_report(result), encoding="utf-8")

    if sarif_out:
        sarif_path = Path(sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(
            json.dumps(render_sarif_report(result), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    if json_out == "-":
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    print(formatter(result))
    if json_out:
        out_path = Path(json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


_emit_outputs = emit_outputs


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.fail_above is not None and not (0 <= args.fail_above <= 100):
        print("Error: --fail-above must be between 0 and 100.", file=sys.stderr)
        return 1

    cfg: dict[str, Any] = {}
    if getattr(args, "config_path", None):
        try:
            cfg = load_config(Path(args.config_path))
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    if args.command == "scan":
        try:
            result = scan_target(Path(args.target), exclude=args.exclude, config=cfg)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        emit_outputs(
            result, format_scan_terminal, args.json_out, args.html_out, args.sarif_out
        )
        if args.fail_above is not None and result["risk"]["score"] > args.fail_above:
            return 2
        return 0

    if args.command == "diff":
        try:
            result = diff_targets(
                Path(args.old_target),
                Path(args.new_target),
                exclude=args.exclude,
                config=cfg,
            )
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        emit_outputs(
            result, format_diff_terminal, args.json_out, args.html_out, args.sarif_out
        )
        if (
            args.fail_above is not None
            and result["risk"]["new_score"] > args.fail_above
        ):
            return 2
        if getattr(args, "fail_on_regression", False) and has_diff_regression(result):
            return 2
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
