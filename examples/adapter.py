# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""A caller-owned adapter over an already admitted list of public file names."""

import json

from berea_community.sdk import adapter_result, normalize_finding


def review(names):
    observations = []
    for name in sorted(set(names)):
        if name.endswith(".draft.md"):
            observations.append(
                normalize_finding(
                    kind="documentation",
                    rule_id="DOC-001",
                    title="Draft document included",
                    source_path=name,
                    line=None,
                    subject="draft",
                    confidence="strong",
                    engine="example-docs",
                    evidence={},
                )
            )
    return adapter_result(
        "example-docs",
        inputs=len(names),
        findings=observations,
        limitations=["Only checks the file name suffix."],
    )


if __name__ == "__main__":
    print(json.dumps(review(["notes.draft.md", "guide.md"]), indent=2))
