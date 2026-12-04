# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
from __future__ import annotations

import json

import pytest

from berea_community.cli import main
from berea_community.sarif import findings_from_sarif
from berea_community.scenario import ScenarioError, evaluate, load_scenario, run_scenario

from conftest import SCENARIOS, write

POSITIVE = ["postgres-open-policy", "android-unsafe-manifest"]
NEGATIVE = ["postgres-hardened", "android-hardened-manifest"]


@pytest.mark.parametrize("name", POSITIVE + NEGATIVE)
def test_shipped_scenarios_pass(name, no_network):
    result, report = run_scenario(SCENARIOS / name / "scenario.json")
    assert result["passed"], result["checks"]
    assert report["security_conclusion"] == "not-established"
    assert no_network == []


@pytest.mark.parametrize("name", POSITIVE)
def test_positive_controls_produce_findings(name):
    _, report = run_scenario(SCENARIOS / name / "scenario.json")
    assert report["findings"]


@pytest.mark.parametrize("name", NEGATIVE)
def test_negative_controls_produce_no_findings_for_their_analyzer(name):
    spec, _ = load_scenario(SCENARIOS / name / "scenario.json")
    _, report = run_scenario(SCENARIOS / name / "scenario.json")
    engines = {f["engine"] for f in report["findings"]}
    assert not engines & {"berea-postgres-policy", "berea-android-manifest"}, report["findings"]
    assert spec["require_analyzers"]


def test_scenario_fails_when_expectation_is_not_met():
    spec, _ = load_scenario(SCENARIOS / "postgres-hardened" / "scenario.json")
    _, report = run_scenario(SCENARIOS / "postgres-hardened" / "scenario.json")
    wrong = {**spec, "expect_present": [{"rule_id": "PG-RLS-003"}], "expect_absent": []}
    result = evaluate(wrong, report)
    assert result["passed"] is False
    assert result["summary"]["failed"] == 1


def test_absent_expectation_fails_if_required_analyzer_did_not_run(tmp_path):
    write(tmp_path, "project/README.md", "nothing to analyse\n")
    write(tmp_path, "scenario.json", json.dumps({
        "schema": "berea-community.scenario.v1", "name": "vacuous", "target": "project",
        "require_analyzers": ["next-headers"], "expect_absent": [{"rule_id": "NEXT-HDR-001"}],
    }))
    result, _ = run_scenario(tmp_path / "scenario.json")
    assert result["passed"] is False
    assert result["checks"][0]["observed_status"] == "unavailable"


def test_scenario_target_cannot_escape_its_directory(tmp_path):
    (tmp_path / "outside").mkdir()
    write(tmp_path, "s/scenario.json", json.dumps({
        "schema": "berea-community.scenario.v1", "name": "escape", "target": "../outside",
        "expect_absent": [{"rule_id": "X"}],
    }))
    with pytest.raises(ScenarioError):
        load_scenario(tmp_path / "s" / "scenario.json")


def test_cli_exit_codes_and_sarif_round_trip(tmp_path, capsys):
    positive = SCENARIOS / "postgres-open-policy" / "project"
    negative = SCENARIOS / "postgres-hardened" / "project"
    sarif_path = tmp_path / "out.sarif"
    json_path = tmp_path / "out.json"

    assert main(["scan", str(positive), "--fail-on", "moderate", "--sarif-out", str(sarif_path), "--json-out", str(json_path)]) == 1
    assert main(["scan", str(negative), "--fail-on", "weak"]) == 0
    assert main(["scan", str(positive)]) == 0  # reporting only, no threshold
    assert main(["scan", str(tmp_path / "missing")]) == 2
    assert main(["scan", str(negative), "--analyzers", "no-such-analyzer"]) == 2
    capsys.readouterr()

    report = json.loads(json_path.read_text())
    sarif = json.loads(sarif_path.read_text())
    assert sarif["version"] == "2.1.0"
    reread = findings_from_sarif(sarif, root=positive)
    assert sorted(f["rule_id"] for f in reread["findings"]) == sorted(f["rule_id"] for f in report["findings"])
    assert reread["tools"] == ["berea-postgres-policy"]


def test_report_contains_no_absolute_paths(tmp_path):
    project = SCENARIOS / "postgres-open-policy" / "project"
    json_path = tmp_path / "r.json"
    main(["scan", str(project), "--json-out", str(json_path), "--format", "json"])
    text = json_path.read_text()
    assert str(project) not in text
    assert "/tmp" not in text and "/var/folders" not in text and "berea-community-snapshot" not in text


def test_scenario_cli(capsys):
    assert main(["scenario", str(SCENARIOS / "android-unsafe-manifest" / "scenario.json")]) == 0
    assert json.loads(capsys.readouterr().out)["passed"] is True


def test_import_sarif_drops_results_outside_root(tmp_path, capsys):
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other Tool"}}, "results": [
        {"ruleId": "R1", "message": {"text": "inside"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.py"}, "region": {"startLine": 3}}}]},
        {"ruleId": "R2", "message": {"text": "outside"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "../../etc/passwd"}}}]},
        {"ruleId": "R3", "message": {"text": "suppressed"}, "suppressions": [{"kind": "inSource"}], "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.py"}}}]},
    ]}]}
    write(tmp_path, "r.sarif", json.dumps(sarif))
    (tmp_path / "root").mkdir()
    assert main(["import-sarif", str(tmp_path / "r.sarif"), "--root", str(tmp_path / "root")]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in out["findings"]] == ["R1"]
    assert out["summary"]["outside_scan_scope"] == 1 and out["summary"]["suppressed_by_tool"] == 1
