# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Explicit scenario contracts: a scan target plus the outcomes it must produce.

A scenario file is JSON::

    {
      "schema": "berea-community.scenario.v1",
      "name": "short-name",
      "description": "what the scenario demonstrates",
      "target": "relative/directory",
      "require_analyzers": ["postgres-policy"],
      "expect_present": [{"rule_id": "PG-RLS-003", "source_path": "db/001.sql"}],
      "expect_absent":  [{"rule_id": "PG-RLS-001"}]
    }

``target`` is resolved relative to the scenario file and must stay inside the
scenario's directory. ``require_analyzers`` must have status ``ran``; otherwise
an ``expect_absent`` check could pass only because nothing looked. A matcher
compares every key it names (``rule_id``, ``source_path``, ``line``, ``subject``,
``confidence``) for equality with a finding.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .scan import ScanError, run_scan

SCENARIO_SCHEMA = "berea-community.scenario.v1"
_MATCH_KEYS = {"rule_id", "source_path", "line", "subject", "confidence"}


class ScenarioError(ValueError):
    """The scenario file is invalid."""


def load_scenario(path: str | Path) -> tuple[dict[str, Any], Path]:
    scenario_path = Path(path).resolve()
    try:
        spec = json.loads(scenario_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScenarioError(
            f"could not read scenario {scenario_path.name}: {type(exc).__name__}"
        ) from exc
    if not isinstance(spec, dict) or spec.get("schema") != SCENARIO_SCHEMA:
        raise ScenarioError(f"scenario must declare schema {SCENARIO_SCHEMA}")
    for key in ("name", "target"):
        if not isinstance(spec.get(key), str) or not spec[key]:
            raise ScenarioError(f"scenario field {key} must be a non-empty string")
    for key in ("expect_present", "expect_absent", "require_analyzers"):
        if not isinstance(spec.get(key, []), list):
            raise ScenarioError(f"scenario field {key} must be a list")
    for key in ("expect_present", "expect_absent"):
        for matcher in spec.get(key, []):
            if (
                not isinstance(matcher, dict)
                or not matcher
                or set(matcher) - _MATCH_KEYS
            ):
                raise ScenarioError(
                    f"{key} entries must be objects using only {sorted(_MATCH_KEYS)}"
                )
    if not spec.get("expect_present") and not spec.get("expect_absent"):
        raise ScenarioError("scenario declares no expectations")
    base = scenario_path.parent
    target = (base / spec["target"]).resolve()
    if not target.is_relative_to(base) or not target.is_dir():
        raise ScenarioError(
            "scenario target must be a directory inside the scenario's directory"
        )
    return spec, target


def _matches(finding: dict[str, Any], matcher: dict[str, Any]) -> bool:
    return all(finding.get(key) == value for key, value in matcher.items())


def evaluate(spec: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    checks = []
    statuses = {entry["name"]: entry["status"] for entry in report["analyzers"]}
    for name in spec.get("require_analyzers", []):
        status = statuses.get(name, "unknown-analyzer")
        checks.append(
            {
                "check": "analyzer-ran",
                "analyzer": name,
                "passed": report.get("coverage", {}).get(name) == "measured",
                "observed_status": status,
                "coverage": report.get("coverage", {}).get(name),
            }
        )
    for matcher in spec.get("expect_present", []):
        hits = [f["finding_id"] for f in report["findings"] if _matches(f, matcher)]
        checks.append(
            {
                "check": "present",
                "matcher": matcher,
                "passed": bool(hits),
                "matched_findings": hits,
            }
        )
    for matcher in spec.get("expect_absent", []):
        hits = [f["finding_id"] for f in report["findings"] if _matches(f, matcher)]
        checks.append(
            {
                "check": "absent",
                "matcher": matcher,
                "passed": not hits,
                "matched_findings": hits,
            }
        )
    return {
        "schema": "berea-community.scenario-result.v1",
        "scenario": spec["name"],
        "description": spec.get("description"),
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
        "summary": {
            "checks": len(checks),
            "failed": sum(1 for c in checks if not c["passed"]),
        },
        "note": "A passing scenario shows these rules behaved as declared on this input. It is not a security certification of any software.",
    }


def run_scenario(
    path: str | Path, **scan_options: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    spec, target = load_scenario(path)
    try:
        report = run_scan(target, **scan_options)
    except ScanError as exc:
        raise ScenarioError(str(exc)) from exc
    return evaluate(spec, report), report
