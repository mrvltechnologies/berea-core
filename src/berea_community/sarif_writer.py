# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Write Berea findings as a SARIF 2.1.0 document.

One SARIF run is written per producing engine, so a report re-read with
``sarif.findings_from_sarif`` keeps each finding's engine. Confidence maps to
SARIF level (strong -> error, moderate -> warning, weak -> note); the Berea
confidence and the ``not-established`` conclusion are kept in result properties.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from . import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"strong": "error", "moderate": "warning", "weak": "note"}


def to_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_engine: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        by_engine.setdefault(str(finding.get("engine") or "berea-community"), []).append(finding)

    runs = []
    for engine, items in sorted(by_engine.items()):
        rules: dict[str, dict[str, Any]] = {}
        results = []
        for finding in items:
            rule_id = str(finding["rule_id"])
            rules.setdefault(rule_id, {
                "id": rule_id,
                "shortDescription": {"text": str(finding.get("title") or rule_id)[:300]},
                "properties": {"tags": sorted({*finding.get("tags", []), *finding.get("standards", [])})},
            })
            location: dict[str, Any] = {"artifactLocation": {"uri": quote(str(finding["source_path"])), "uriBaseId": "SRCROOT"}}
            if isinstance(finding.get("line"), int):
                location["region"] = {"startLine": finding["line"]}
            results.append({
                "ruleId": rule_id,
                "level": _LEVEL.get(str(finding.get("confidence")), "warning"),
                "message": {"text": str(finding.get("title") or rule_id)},
                "locations": [{"physicalLocation": location}],
                "partialFingerprints": {"bereaFindingId": str(finding["finding_id"])},
                "properties": {
                    "confidence": finding.get("confidence"),
                    "kind": finding.get("kind"),
                    "subject": finding.get("subject"),
                    "security_conclusion": finding.get("security_conclusion", "not-established"),
                },
            })
        runs.append({
            "tool": {"driver": {
                "name": engine,
                "informationUri": "https://github.com/mrvltechnologies/berea-core",
                "version": __version__,
                "rules": [rules[key] for key in sorted(rules)],
            }},
            "originalUriBaseIds": {"SRCROOT": {"description": {"text": "The scanned directory"}}},
            "results": results,
        })
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}
