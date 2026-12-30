# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Command-line interface for Berea Core (community edition).

Exit codes
----------
0  completed; nothing at or above ``--fail-on`` (scan) / every check passed (scenario)
1  findings at or above ``--fail-on`` (scan) / a scenario check failed
2  invalid input or the scan could not be performed
3  a selected analyzer failed while running (its result is missing, not clean)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__, advisory, application_map, intent, regression, sdk
from .explore import explore
from .investigate import investigate
from .sarif import SarifError, import_sarif_report
from .sarif_writer import to_sarif
from .scan import (
    CONFIDENCE_ORDER,
    ScanError,
    analyzer_catalogue,
    doctor,
    findings_at_or_above,
    run_scan,
)
from .scenario import ScenarioError, run_scenario


def _write_json(value: Any, path: str | None) -> None:
    text = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if path is None or path == "-":
        sys.stdout.write(text)
    else:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8")


def _scan_options(args: argparse.Namespace) -> dict[str, Any]:
    return {
        "feed": getattr(args, "feed", None),
        "commit": getattr(args, "commit", None),
        "analyzers": [a.strip() for a in args.analyzers.split(",") if a.strip()]
        if args.analyzers
        else None,
        "external_tools": args.external_tools,
        "allow_network": args.allow_network,
        "tool_timeout_seconds": args.tool_timeout,
    }


def _text_summary(report: dict[str, Any]) -> str:
    lines = [
        f"Berea Core {report['tool']['version']} scan ({report['source']['mode']})"
    ]
    for entry in report["analyzers"]:
        if entry["status"] in {"not-selected", "not-enabled"}:
            continue
        detail = f" - {entry['reason']}" if entry.get("reason") else ""
        count = (
            f" ({(entry.get('summary') or {}).get('findings', 0)} findings)"
            if entry["status"] == "ran"
            else ""
        )
        state = report["coverage"][entry["name"]]
        measured = f" ({entry['inputs']} inputs)" if "inputs" in entry else ""
        lines.append(f"  {entry['name']:<17} {state}{measured}{count}{detail}")
    lines.append(
        f"Findings: {report['summary']['findings']} {report['summary']['by_confidence']}"
    )
    for finding in report["findings"]:
        where = (
            f"{finding['source_path']}:{finding['line']}"
            if finding.get("line")
            else finding["source_path"]
        )
        lines.append(
            f"  [{finding['confidence']}] {finding['rule_id']} {where} - {finding['title']}"
        )
    lines.append(
        "Security conclusion: not established. Findings are observations to verify."
    )
    return "\n".join(lines) + "\n"


def _exit_for(report: dict[str, Any], fail_on: str) -> int:
    if any(entry["status"] == "error" for entry in report["analyzers"]):
        return 3
    if fail_on != "none" and findings_at_or_above(report, fail_on):
        return 1
    return 0


def _add_scan_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--advisories", help="local OSV JSON snapshot with explicit affected versions"
    )
    parser.add_argument(
        "--analyzers",
        help="comma-separated analyzer names to run, or 'auto' for those whose file types are present (default: all enabled)",
    )
    parser.add_argument(
        "--external-tools",
        action="store_true",
        help="also run third-party analyzers found on PATH (not sandboxed; see SECURITY.md)",
    )
    parser.add_argument(
        "--allow-network",
        action="store_true",
        help="with --external-tools, also run the dependency audits that contact public advisory databases (this selects analyzers; it does not isolate other tools from the network)",
    )
    parser.add_argument(
        "--tool-timeout",
        type=int,
        default=300,
        metavar="SECONDS",
        help="maximum run time per third-party tool (default 300)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="berea-community",
        description="Local, evidence-first static verification. No account, service or network access is required.",
    )
    parser.add_argument(
        "--version", action="version", version=f"berea-community {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a directory and report findings")
    scan.add_argument("path", help="directory to scan")
    scan.add_argument(
        "--commit",
        help="scan this commit of a Git repository instead of the working tree",
    )
    _add_scan_flags(scan)
    scan.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="standard output format (default text)",
    )
    scan.add_argument(
        "--json-out", metavar="FILE", help="write the full JSON report to FILE"
    )
    scan.add_argument(
        "--sarif-out", metavar="FILE", help="write findings as SARIF 2.1.0 to FILE"
    )
    scan.add_argument(
        "--fail-on",
        choices=("none", *CONFIDENCE_ORDER),
        default="none",
        help="exit 1 when a finding has at least this confidence (default none)",
    )

    investigation = sub.add_parser(
        "investigate", help="locate candidate evidence for a question locally"
    )
    investigation.add_argument("path", help="directory to investigate")
    investigation.add_argument(
        "--question",
        required=True,
        help="investigative question; separate facets with semicolons",
    )
    investigation.add_argument("--commit", help="investigate this local Git commit")
    investigation.add_argument(
        "--max-regions",
        type=int,
        default=6,
        help="maximum distinct candidate regions (1–20)",
    )
    investigation.add_argument(
        "--json-out", metavar="FILE", help="write report to FILE instead of stdout"
    )

    exploration = sub.add_parser(
        "explore", help="bounded model-free exploration with working memory"
    )
    exploration.add_argument("path", help="directory to explore")
    exploration.add_argument(
        "--question", required=True, help="question; separate facets with semicolons"
    )
    exploration.add_argument("--commit", help="explore this local Git commit")
    exploration.add_argument(
        "--max-actions", type=int, default=6, help="maximum regions read (1–12)"
    )
    exploration.add_argument(
        "--json-out", metavar="FILE", help="write report to FILE instead of stdout"
    )

    sub.add_parser("analyzers", help="list analyzers and whether they can run here")

    importer = sub.add_parser(
        "import-sarif", help="normalise a SARIF report produced by another tool"
    )
    importer.add_argument("report", help="SARIF 2.1.0 file")
    importer.add_argument(
        "--root", help="scanned directory, used to reject results outside it"
    )

    scenario = sub.add_parser(
        "scenario", help="run a scenario contract and check its expected outcomes"
    )
    scenario.add_argument("scenario", help="scenario JSON file")
    _add_scan_flags(scenario)
    scenario.add_argument(
        "--json-out",
        metavar="FILE",
        help="write the scenario result and scan report to FILE",
    )
    for command, help_text in (
        ("doctor", "check local prerequisites without running tools"),
        ("diff", "gate newly introduced findings between local commits"),
        ("map", "export source-backed static relationships"),
    ):
        item = sub.add_parser(command, help=help_text)
        item.add_argument("path", nargs="?", default=".")
        item.add_argument("--commit", default="HEAD" if command == "diff" else None)
        item.add_argument("--json-out")
        if command == "map":
            item.add_argument("--html-out", help="create a new standalone HTML file")
        else:
            item.add_argument("--advisories", help="local OSV JSON snapshot")
        if command == "diff":
            item.add_argument("--since", required=True)
            item.add_argument("--fail-on", choices=CONFIDENCE_ORDER, default="moderate")
            item.add_argument("--require-intent", action="store_true")
    evidence = sub.add_parser(
        "verify-evidence", help="verify report consistency and optional external digest"
    )
    evidence.add_argument("file")
    evidence.add_argument("--sha256")
    intent.commands(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if getattr(args, "advisories", None):
            try:
                args.feed = advisory.load_feed(args.advisories)
            except (
                ValueError,
                KeyError,
                AttributeError,
                OSError,
                TypeError,
                RecursionError,
            ) as exc:
                raise ScanError(
                    "invalid or unsupported offline advisory snapshot"
                ) from exc
        else:
            args.feed = None
        if args.command == "verify-evidence":
            _write_json(sdk.verify(sdk.read_json(args.file), args.sha256), None)
            return 0
        if args.command in {"doctor", "diff", "map"}:
            code = 0
            if args.command == "doctor":
                result = doctor(args.path, args.commit, args.feed)
            elif args.command == "map":
                result = application_map.build(args.path, args.commit)
                if args.html_out:
                    if (
                        args.json_out
                        and Path(args.json_out).resolve()
                        == Path(args.html_out).resolve()
                    ):
                        raise ScanError("choose separate output files")
                    with Path(args.html_out).open("x", encoding="utf-8") as stream:
                        stream.write(application_map.render(result))
            else:
                result, code = regression.diff(
                    args.path,
                    args.since,
                    args.commit,
                    threshold=args.fail_on,
                    feed=args.feed,
                    require_intent=args.require_intent,
                )
            if args.json_out and args.json_out != "-":
                with Path(args.json_out).open("x", encoding="utf-8") as out:
                    json.dump(result, out, indent=2, sort_keys=True)
            else:
                _write_json(result, None)
            return code
        if args.command in {
            "constitution",
            "understand",
            "changes",
            "assumptions",
            "intent",
            "verify",
        }:
            report, code = intent.execute(args)
            if args.json_out and args.json_out != "-":
                with Path(args.json_out).open("x", encoding="utf-8") as out:
                    json.dump(report, out, indent=2, sort_keys=True)
            else:
                _write_json(report, None)
            return code
        if args.command == "investigate":
            _write_json(
                investigate(
                    args.path,
                    args.question,
                    commit=args.commit,
                    max_regions=args.max_regions,
                ),
                args.json_out,
            )
            return 0
        if args.command == "explore":
            _write_json(
                explore(
                    args.path,
                    args.question,
                    commit=args.commit,
                    max_actions=args.max_actions,
                ),
                args.json_out,
            )
            return 0
        if args.command == "analyzers":
            _write_json({"analyzers": analyzer_catalogue()}, None)
            return 0
        if args.command == "import-sarif":
            _write_json(import_sarif_report(args.report, root=args.root), None)
            return 0
        if args.command == "scan":
            report = run_scan(args.path, **_scan_options(args))
            if args.json_out:
                _write_json(report, args.json_out)
            if args.sarif_out:
                _write_json(to_sarif(report["findings"]), args.sarif_out)
            if args.format == "json":
                _write_json(report, None)
            else:
                sys.stdout.write(_text_summary(report))
            return _exit_for(report, args.fail_on)
        if args.command == "scenario":
            result, report = run_scenario(args.scenario, **_scan_options(args))
            if args.json_out:
                _write_json({"result": result, "report": report}, args.json_out)
            _write_json(result, None)
            if any(entry["status"] == "error" for entry in report["analyzers"]):
                return 3
            return 0 if result["passed"] else 1
    except (ScanError, ScenarioError, SarifError) as exc:
        sys.stderr.write(f"berea-community: {exc}\n")
        return 2
    except (OSError, ValueError, RecursionError):
        sys.stderr.write(
            "berea-community: invalid or incomplete input, evidence or output path\n"
        )
        return 2
    except Exception as exc:  # never let a crash look like a findings result (exit 1)
        sys.stderr.write(
            f"berea-community: internal error ({type(exc).__name__}); no result was produced\n"
        )
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
