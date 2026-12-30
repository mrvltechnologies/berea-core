# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Trusted action entry point. Keep the checkout off the Python import path."""

import json
import os
import re
import sys
import tempfile
from pathlib import Path


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from berea_community.regression import diff
    from berea_community.scan import ScanError

    base, head, level, intent = (
        os.environ["BEREA_" + k] for k in ("BASE", "HEAD", "LEVEL", "INTENT")
    )
    if (
        not all(re.fullmatch("[0-9a-f]{40}", ref) for ref in (base, head))
        or level not in ("weak", "moderate", "strong")
        or intent not in ("true", "false")
    ):
        print("Expected full local commit IDs, confidence and literal true or false.")
        return 2
    try:
        report, code = diff(
            os.environ["GITHUB_WORKSPACE"],
            base,
            head,
            threshold=level,
            require_intent=intent == "true",
        )
    except (ScanError, ValueError, OSError):
        print("Comparison unavailable. Check repository history and input bounds.")
        return 2
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=os.environ["RUNNER_TEMP"],
        prefix="berea-",
        suffix=".json",
        delete=False,
    ) as f:
        json.dump(report, f, indent=2, sort_keys=True)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("report=" + f.name, file=output)
    # Never write repository-controlled text to runner command channels.
    print("New observations at threshold:", report["at_threshold"])
    print("Coverage gaps:", len(report["coverage_gaps"]))
    if intent == "true":
        print("Intent review required:", report["constitution"]["review_required"])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
