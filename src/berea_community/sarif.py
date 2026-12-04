# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Read SARIF 2.1.0 reports into Berea findings.

SARIF is the common interchange format for static-analysis results. Reading it
lets Berea take the output of any tool that emits it, either from an adapter
that ran the tool or from a report the caller supplies.

A SARIF result is an observation by another engine. It is normalized with a
security conclusion of ``not-established`` like every other finding, results the
producing tool marked as suppressed are counted but not reported, and results
that point outside the scanned tree are counted and dropped rather than
reported against a path Berea did not read.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .findings import normalize_finding


class SarifError(ValueError):
    """The document is not a usable SARIF report."""


_LEVEL_CONFIDENCE = {"error": "strong", "warning": "moderate", "note": "weak", "none": "weak"}


def load_sarif(path: str | Path) -> dict[str, Any]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SarifError(f"could not read SARIF report {Path(path).name}: {type(exc).__name__}") from exc
    return payload


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("text") or value.get("markdown") or "")
    return str(value or "")


def _relative_path(uri: str, root: Path | None, base: str | None) -> str | None:
    """Return a path relative to ``root``, or None when it lies outside it."""
    parsed = urlparse(uri)
    if parsed.scheme not in ("", "file"):
        return None
    raw = unquote(parsed.path if parsed.scheme == "file" else uri)
    if not raw:
        return None
    candidate = Path(raw)
    if not candidate.is_absolute() and base:
        base_parsed = urlparse(base)
        base_path = Path(unquote(base_parsed.path if base_parsed.scheme == "file" else base))
        if base_path.is_absolute():
            candidate = base_path / candidate
    if candidate.is_absolute():
        if root is None:
            return None
        try:
            return candidate.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return None
    parts = candidate.parts
    if ".." in parts:
        if root is None:
            return None
        try:
            return (root / candidate).resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return None
    return candidate.as_posix().removeprefix("./")


def findings_from_sarif(
    payload: Any,
    *,
    root: str | Path | None = None,
    engine: str | None = None,
    kind: str = "sarif-observation",
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Normalize every run in a SARIF document.

    ``engine`` overrides the tool name recorded in the report (used by adapters
    that ran the tool themselves). Returns findings plus counts of what was
    dropped and why.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("runs"), list):
        raise SarifError("not a SARIF document: missing runs")
    root_path = Path(root) if root is not None else None
    findings: list[dict[str, Any]] = []
    tools: list[str] = []
    suppressed = outside_scope = unlocated = 0
    execution_failures: list[str] = []

    for run in payload["runs"]:
        if not isinstance(run, dict):
            raise SarifError("not a SARIF document: run is not an object")
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = engine or str(driver.get("name") or "unknown-sarif-tool").strip().lower().replace(" ", "-")
        if tool_name not in tools:
            tools.append(tool_name)
        rules = {str(rule.get("id")): rule for rule in driver.get("rules") or [] if isinstance(rule, dict)}
        bases = {
            key: str((value or {}).get("uri") or "")
            for key, value in (run.get("originalUriBaseIds") or {}).items() if isinstance(value, dict)
        }
        for invocation in run.get("invocations") or []:
            if isinstance(invocation, dict) and invocation.get("executionSuccessful") is False:
                execution_failures.append(tool_name)

        for result in run.get("results") or []:
            if not isinstance(result, dict):
                raise SarifError("not a SARIF document: result is not an object")
            if result.get("suppressions"):
                suppressed += 1
                continue
            if result.get("kind") in {"pass", "notApplicable", "informational"}:
                continue
            rule_id = str(result.get("ruleId") or (result.get("rule") or {}).get("id") or "unidentified-rule")
            rule = rules.get(rule_id, {})
            level = str(
                result.get("level")
                or (rule.get("defaultConfiguration") or {}).get("level")
                or "warning"
            )
            locations = result.get("locations") or []
            physical = (locations[0].get("physicalLocation") or {}) if locations and isinstance(locations[0], dict) else {}
            artifact = physical.get("artifactLocation") or {}
            uri = str(artifact.get("uri") or "")
            if not uri:
                unlocated += 1
                continue
            source_path = _relative_path(uri, root_path, bases.get(str(artifact.get("uriBaseId") or "")))
            if source_path is None:
                outside_scope += 1
                continue
            region = physical.get("region") or {}
            line = region.get("startLine")
            message = _text(result.get("message")) or _text(rule.get("shortDescription")) or rule_id
            properties = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
            findings.append(normalize_finding(
                kind=kind,
                rule_id=rule_id,
                title=message.strip().splitlines()[0][:300] if message.strip() else rule_id,
                source_path=source_path,
                line=line if isinstance(line, int) else None,
                subject=rule_id,
                evidence={
                    "level": level,
                    "column": region.get("startColumn"),
                    "end_line": region.get("endLine"),
                    "rule_name": rule.get("name"),
                    "help_uri": rule.get("helpUri"),
                    "security_severity": properties.get("security-severity"),
                },
                confidence=_LEVEL_CONFIDENCE.get(level, "moderate"),
                engine=tool_name,
                tags=[*(tags or []), *[str(t) for t in properties.get("tags") or [] if isinstance(t, str)]],
            ))

    findings = list({str(f["finding_id"]): f for f in findings}.values())
    return {
        "tools": tools,
        "findings": findings,
        "summary": {
            "findings": len(findings),
            "suppressed_by_tool": suppressed,
            "outside_scan_scope": outside_scope,
            "without_location": unlocated,
            "runs": len(payload["runs"]),
        },
        "execution_failures": sorted(set(execution_failures)),
        "security_conclusion": "not-established",
    }


def import_sarif_report(path: str | Path, *, root: str | Path | None = None) -> dict[str, Any]:
    """Normalize a caller-supplied SARIF file. Berea did not run the tool."""
    report = findings_from_sarif(load_sarif(path), root=root)
    report["report"] = Path(path).name
    report["limitations"] = [
        "Berea did not run this tool. The report is caller-supplied and is not verified to describe the scanned commit.",
        "Results the producing tool marked as suppressed, and results outside the scanned tree, are counted but not reported.",
    ]
    return report
