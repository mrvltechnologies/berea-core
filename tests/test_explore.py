# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
import json

import pytest

from berea_community.cli import main
from berea_community.explore import explore
from berea_community.investigate import investigate
from berea_community.scan import ScanError

Q = "what is the free limit; is it enforced when opening a tool"


def put(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def corpus(root):
    put(root, "Sources/Usage.swift", "struct Usage {\n    static let freeDailyLimit = 3\n    func canUse(tool: String) -> Bool {\n"
                                     "        return count(tool: tool) < Usage.freeDailyLimit\n    }\n}\n")
    put(root, "Sources/Home.swift", "func open(tool: String) {\n    guard usage.canUse(tool: tool) else { showPaywall(); return }\n    run(tool)\n}\n")
    put(root, "docs/design.md", "Free users get a daily limit.\n")


def test_reads_value_then_enforcement_without_rereads(tmp_path, no_network):
    corpus(tmp_path)
    r = explore(tmp_path, Q)
    paths = [t["path"] for t in r["trail"]]
    assert "Sources/Usage.swift" in paths and "Sources/Home.swift" in paths
    assert r["metrics"]["rereads"] == 0
    spans = [(t["path"], t["start_line"], t["end_line"]) for t in r["trail"]]
    assert len(spans) == len(set(spans))
    assert r["conclusion"] == "not-established"
    assert r["coverage"][0]["status"] == "declaration-read"
    assert no_network == []


def test_deterministic_and_anchors_only(tmp_path):
    corpus(tmp_path)
    a, b = explore(tmp_path, Q), explore(tmp_path, Q)
    assert a["trail"] == b["trail"]
    assert "freeDailyLimit" not in json.dumps(a) and "guard" not in json.dumps(a)


def test_consumer_followed_from_declared_value(tmp_path):
    put(tmp_path, "a/Config.swift", "enum Config {\n    static let dailyQuota = 3\n}\n")
    put(tmp_path, "b/Gate.swift", "func allowed() -> Bool {\n    return used < Config.dailyQuota\n}\n")
    put(tmp_path, "c/Other.swift", "func unrelated() {}\n")
    r = explore(tmp_path, "what is the daily quota value; where is it enforced", max_actions=4)
    assert [t["path"] for t in r["trail"][:2]] == ["a/Config.swift", "b/Gate.swift"]


def test_function_locals_are_not_declarations(tmp_path):
    put(tmp_path, "m.swift", "func work() {\n    let quota = 3\n    print(quota)\n}\n")
    r = explore(tmp_path, "what is the quota value")
    assert r["coverage"][0]["status"] != "declaration-read"


def test_secret_named_and_hidden_paths_excluded(tmp_path):
    corpus(tmp_path)
    put(tmp_path, "secrets/limit_token.py", "FREE_LIMIT = 99\n")
    put(tmp_path, ".hidden/limit.py", "FREE_LIMIT = 98\n")
    r = explore(tmp_path, Q)
    assert all("secret" not in t["path"] and not t["path"].startswith(".") for t in r["trail"])


def test_contrast_facet_does_not_chase_excluded_term(tmp_path):
    put(tmp_path, "real.py", "QUOTA_LIMIT = 4\n")
    put(tmp_path, "legacy.py", "LEGACY_LIMIT = 9\n")
    inv = investigate(tmp_path, "the quota limit rather than the legacy limit", max_regions=1)
    assert inv["regions"][0]["path"] == "real.py"


def test_bounds_and_errors(tmp_path):
    corpus(tmp_path)
    assert len(explore(tmp_path, Q, max_actions=1)["trail"]) == 1
    for bad in (0, 13):
        with pytest.raises(ScanError):
            explore(tmp_path, Q, max_actions=bad)
    with pytest.raises(ScanError):
        explore(tmp_path, "")


def test_cli_explore(tmp_path, capsys, no_network):
    corpus(tmp_path)
    assert main(["explore", str(tmp_path), "--question", Q, "--max-actions", "3"]) == 0
    assert json.loads(capsys.readouterr().out)["schema"] == "berea-community.exploration.v1"
