# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
import json

import pytest

from berea_community.cli import main
from berea_community.investigate import investigate
from berea_community.scan import ScanError


def put(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("question,expected", [
    ("What is the quota limit?", "src/quota.py"),
    ("Where is quota enforced?", "src/gate.py"),
    ("What is the intended quota contract?", "docs/requirements.md"),
    ("What tests cover quota?", "tests/test_quota.py"),
])
def test_need_aware_ranking(tmp_path, question, expected, no_network):
    put(tmp_path, "src/quota.py", "QUOTA_LIMIT = 4\n")
    put(tmp_path, "src/gate.py", "if quota_enforced():\n    return False\n")
    put(tmp_path, "docs/requirements.md", "The intended quota contract is four.\n")
    put(tmp_path, "tests/test_quota.py", "def test_quota():\n    assert quota() == 4\n")
    report = investigate(tmp_path, question, max_regions=1)
    assert report["regions"][0]["path"] == expected
    assert report["conclusion"] == "not-established"
    assert no_network == []


def test_facets_deduplicate_and_abstain(tmp_path):
    put(tmp_path, "quota.py", "quota_limit = 4\n")
    report = investigate(tmp_path, "quota limit; quota value; unicorn", max_regions=2)
    assert len(report["regions"]) == 1
    assert report["regions"][0]["facet_ids"] == [1, 2]
    assert report["coverage"][2]["status"] == "unresolved"
    assert report["coverage"][0]["status"] == "candidate-located-not-validated"


def test_exclusions_and_no_excerpts(tmp_path):
    put(tmp_path, "passwords.txt", "quota secret_literal")
    put(tmp_path, "docs/token.md", "quota secret_literal")
    put(tmp_path, "notes.txt", "quota secret_literal")
    put(tmp_path, ".env", "quota secret_literal")
    put(tmp_path, "quota.py", "quota_limit = 'secret_literal'\n")
    report = investigate(tmp_path, "quota limit")
    assert [r["path"] for r in report["regions"]] == ["quota.py"]
    assert "secret_literal" not in json.dumps(report)
    assert len(report["regions"][0]["file_sha256"]) == 64


def test_cli_and_invalid_budget(tmp_path, capsys):
    put(tmp_path, "main.swift", "let quotaLimit = 4\n")
    assert main(["investigate", str(tmp_path), "--question", "quota limit"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["regions"][0]["path"] == "main.swift"
    assert report["orientation"]["source_files_read_by_language"] == {"swift": 1}
    with pytest.raises(ScanError):
        investigate(tmp_path, "quota", max_regions=21)
    assert main(["investigate", str(tmp_path), "--question", "quota", "--max-regions", "0"]) == 2


def test_region_budget_and_stable_order(tmp_path):
    for i in range(10):
        put(tmp_path, f"src/quota{i}.py", "quota_limit = 4\n")
    a = investigate(tmp_path, "quota limit", max_regions=3)
    b = investigate(tmp_path, "quota limit", max_regions=3)
    assert a["regions"] == b["regions"]
    assert len(a["regions"]) == 3
