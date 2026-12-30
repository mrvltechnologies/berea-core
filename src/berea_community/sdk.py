# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Public v1 data contract. Adapters run in the caller's process, never via plugin discovery."""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from .findings import normalize_finding, stable_finding_id

__all__ = [
    "normalize_finding",
    "adapter_result",
    "verify",
    "ADAPTER_SCHEMA",
    "REPORT_SCHEMA",
    "EVIDENCE_SCHEMA",
]

ADAPTER_SCHEMA = "berea-community.adapter.v1"
REPORT_SCHEMA = "berea-community.scan-report.v1"
EVIDENCE_SCHEMA = "berea-community.evidence.v1"
LEVELS = {"weak": 1, "moderate": 2, "strong": 3}


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def read_json(path, limit=32 * 1024 * 1024):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("bounded local JSON file required")

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate key")
        return result

    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized input")
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=unique,
        parse_constant=lambda _: reject(),
    )


def reject():
    raise ValueError("invalid Community evidence")


def validate_finding(f):
    if not isinstance(f, dict) or any(
        not isinstance(f.get(k), str) or not f[k]
        for k in ("kind", "source_path", "rule_id", "title", "engine", "confidence")
    ):
        reject()
    path = f["source_path"]
    if (
        any(x in ("", ".", "..") for x in path.split("/"))
        or "\\" in path
        or ":" in path
        or any(ord(c) < 32 for c in path)
        or f["confidence"] not in LEVELS
        or not isinstance(f.get("subject"), str)
        or f.get("security_conclusion") != "not-established"
        or not isinstance(f.get("evidence"), dict)
        or "line" not in f
        or any(
            not isinstance(f.get(k), list) or not all(isinstance(v, str) for v in f[k])
            for k in ("tags", "standards")
        )
    ):
        reject()
    if f["line"] is not None and (type(f["line"]) is not int or f["line"] < 1):
        reject()
    if f.get("finding_id") != stable_finding_id(
        *(f[k] for k in ("kind", "source_path", "line", "rule_id", "subject"))
    ):
        reject()


def adapter_result(name, *, inputs, findings, limitations, partial=False):
    """Construct a portable result for an explicit adapter. Inputs count examined units."""
    if not isinstance(name, str) or not re.fullmatch("[a-z][a-z0-9-]{0,63}", name):
        reject()
    if (
        type(inputs) is not int
        or inputs < 0
        or type(partial) is not bool
        or not isinstance(findings, list)
    ):
        reject()
    if not isinstance(limitations, list) or not all(
        isinstance(v, str) for v in limitations
    ):
        reject()
    for f in findings:
        validate_finding(f)
    if len({f["finding_id"] for f in findings}) != len(findings) or (
        not inputs and findings
    ):
        reject()
    return dict(
        schema=ADAPTER_SCHEMA,
        name=name,
        inputs=inputs,
        findings=findings,
        partial=partial,
        limitations=limitations,
        security_conclusion="not-established",
    )


def summary(rows, findings):
    statuses = {}
    for row in rows:
        statuses.setdefault(row["status"], []).append(row["name"])
    return dict(
        findings=len(findings),
        by_confidence=dict(Counter(f["confidence"] for f in findings)),
        by_rule=dict(Counter(f["rule_id"] for f in findings)),
        analyzers_by_status={k: sorted(v) for k, v in statuses.items()},
    )


def state(row):
    if row["status"] != "ran":
        return row["status"]
    if row["partial"]:
        return "partial"
    return "measured" if row["inputs"] > 0 else "empty"


def seal(report):
    report["coverage"] = {r["name"]: state(r) for r in report["analyzers"]}
    return {**report, "evidence": {"schema": EVIDENCE_SCHEMA, "sha256": digest(report)}}


def verify(value, expected=None):
    """Check format, internal consistency and optional separately obtained digest. No trust grant."""
    try:
        if value["schema"] == ADAPTER_SCHEMA:
            canonical = adapter_result(
                value["name"],
                **{
                    k: value[k]
                    for k in ("inputs", "findings", "limitations", "partial")
                },
            )
            if value != canonical:
                reject()
            identity = digest(value)
        elif value["schema"] == REPORT_SCHEMA:
            from .scan import ANALYZERS

            bare = dict(value)
            receipt = bare.pop("evidence")
            identity = digest(bare)
            if (
                receipt != {"schema": EVIDENCE_SCHEMA, "sha256": identity}
                or bare["security_conclusion"] != "not-established"
            ):
                reject()
            if (
                not isinstance(bare["inventory"], dict)
                or not isinstance(bare["options"], dict)
                or not isinstance(bare["limitations"], list)
            ):
                reject()
            if bare["tool"]["name"] != "berea-community" or bare["source"][
                "mode"
            ] not in ("working-tree", "pinned-commit"):
                reject()
            if bare["source"]["mode"] == "pinned-commit" and not re.fullmatch(
                "[a-f0-9]{40}|[a-f0-9]{64}", bare["source"]["commit"]
            ):
                reject()
            rows = bare["analyzers"]
            findings = bare["findings"]
            if (
                not isinstance(rows, list)
                or not isinstance(findings, list)
                or [r["name"] for r in rows] != list(ANALYZERS)
            ):
                reject()
            for r in rows:
                if type(r["applicable"]) is not bool:
                    reject()
                if r["status"] != "ran" and ("inputs" in r or "partial" in r):
                    reject()
                if r["kind"] != ANALYZERS[r["name"]][0] or r["status"] not in {
                    "ran",
                    "not-selected",
                    "not-enabled",
                    "error",
                    "unavailable",
                }:
                    reject()
                if r["status"] == "ran":
                    if (
                        type(r["inputs"]) is not int
                        or r["inputs"] < 0
                        or type(r["partial"]) is not bool
                    ):
                        reject()
                    if (
                        not isinstance(r["summary"], dict)
                        or type(r["summary"].get("findings")) is not int
                        or r["summary"]["findings"] < 0
                    ):
                        reject()
                    if not r["inputs"] and r["summary"]["findings"]:
                        reject()
                    if (
                        r["kind"] in {"external", "network"}
                        and bare["options"]["external_tools"] is not True
                    ):
                        reject()
                    if (
                        r["kind"] == "network"
                        and bare["options"]["allow_network"] is not True
                    ):
                        reject()
                    if r["kind"] == "snapshot" and not re.fullmatch(
                        "[0-9a-f]{64}", bare["advisory_snapshot_sha256"]
                    ):
                        reject()
            if len(findings) > sum(
                r["summary"]["findings"] for r in rows if r["status"] == "ran"
            ):
                reject()
            for f in findings:
                validate_finding(f)
            if len({f["finding_id"] for f in findings}) != len(findings) or bare[
                "summary"
            ] != summary(rows, findings):
                reject()
            if bare["coverage"] != {r["name"]: state(r) for r in rows}:
                reject()
        else:
            reject()
        if expected is not None and expected != identity:
            reject()
        return dict(
            sha256=identity,
            consistent=True,
            authenticated=False,
            release_authoritative=False,
        )
    except (KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ValueError("invalid Community evidence") from exc
