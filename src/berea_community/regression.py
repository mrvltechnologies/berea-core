# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Compare pinned source observations. No baseline report supplied by the project."""

from collections import defaultdict

from . import constitution, intent, sdk
from .scan import ScanError, run_scan
from .scan_source import ScanSourceError, resolve_commit


def additions(before, after):
    # Preserve multiplicity through line shifts. A more confident observation still merits review.
    groups = defaultdict(list)

    def key(f):
        return tuple(
            f[k] for k in ("engine", "source_path", "kind", "rule_id", "subject")
        )

    for f in before:
        groups[key(f)].append(sdk.LEVELS[f["confidence"]])
    added = []
    for f in sorted(after, key=lambda x: -sdk.LEVELS[x["confidence"]]):
        previous = groups[key(f)]
        level = sdk.LEVELS[f["confidence"]]
        if previous and max(previous) >= level:
            previous.remove(max(previous))
        else:
            added.append(f)
    return added


def diff(root, base, head, *, threshold="moderate", feed=None, require_intent=False):
    try:
        revisions = [resolve_commit(root, ref) for ref in (base, head)]
    except ScanSourceError as exc:
        raise ScanError("both local commits must resolve") from exc
    gaps = []
    reports = []
    for side, rev in zip(("base", "head"), revisions):
        report = run_scan(root, commit=rev, analyzers=["auto"], feed=feed)
        sdk.verify(report)
        reports.append(report)
        if report["source"]["skipped"] or "error" in report["inventory"]:
            gaps.append([side, "snapshot", "incomplete"])
        for row in report["analyzers"]:
            if row["kind"] == "builtin" or (feed and row["kind"] == "snapshot"):
                state = report["coverage"][row["name"]]
                if row["applicable"] and state != "measured":
                    gaps.append([side, row["name"], state])
    old, new = reports
    if not require_intent and not any(
        "measured" in r["coverage"].values() for r in reports
    ):
        gaps.append(["comparison", "no-measured-inputs", "empty"])
    added = additions(old["findings"], new["findings"])
    count = sum(sdk.LEVELS[f["confidence"]] >= sdk.LEVELS[threshold] for f in added)
    review = None
    if require_intent:
        contract = intent.assess(root, since=revisions[0], commit=revisions[1])
        review = constitution.evaluate(
            contract, ["tests", "baseline", "complete-input"]
        )
    result = dict(
        schema="berea-community.regression.v1",
        threshold=threshold,
        scans=[
            dict(
                commit=r["source"]["commit"],
                evidence=r["evidence"],
                coverage=r["coverage"],
            )
            for r in reports
        ],
        introduced=added,
        at_threshold=count,
        coverage_gaps=gaps,
        constitution=review,
        advisory_snapshot_sha256=new["advisory_snapshot_sha256"],
        security_conclusion="not-established",
        release_authoritative=False,
        limitations=[
            "Built-ins and optional offline snapshot only. Same-file moves of identical observations are indistinguishable.",
            "No observed regression does not imply a complete assessment.",
        ],
    )
    return result, 3 if gaps else int(
        bool(count or (review and review["review_required"]))
    )
