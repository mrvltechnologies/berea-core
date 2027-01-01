# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Public examples only. No remote calls, external engines or actual package installation."""

import json
import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import SCENARIOS, write
from test_intent import commit, fixture

from berea_community import sdk
from berea_community.advisory import load_feed
from berea_community.application_map import build
from berea_community.cli import main
from berea_community.regression import additions, diff
from berea_community.scan import run_scan
from berea_community.scenario import evaluate

ROOT = Path(__file__).parents[1]


def record():
    return {
        "id": "TEST-1",
        "aliases": ["CVE-2099-12345"],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Sample-Demo"},
                "versions": ["2.0"],
            },
            {
                "package": {"ecosystem": "npm", "name": "@example/demo"},
                "versions": ["3.0"],
            },
        ],
    }


def test_doctor_does_not_run_tools_or_scan_for_findings(
    tmp_path, monkeypatch, capsys, no_network
):
    write(tmp_path, "app/project.yml", "name: Demo")
    write(tmp_path, "supabase/config.toml", "")
    write(tmp_path, "run.sh", "echo sample")
    write(tmp_path, "requirements.txt", "sample==1")
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess")
    )
    assert main(["doctor", str(tmp_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert not report["execution_performed"]
    rows = {r["name"]: r["state"] for r in report["analyzers"]}
    assert rows["ios-config"] == rows["postgres-policy"] == "ready"
    assert rows["offline-osv"] == rows["shellcheck"] == "missing-prerequisite"
    assert rows["swift-source"] == "no-matching-input"


def test_required_check_needs_nonempty_parse(tmp_path, no_network):
    spec = {"name": "sample", "require_analyzers": ["android-manifest"]}
    report = run_scan(tmp_path)
    assert report["coverage"]["android-manifest"] == "empty"
    assert not evaluate(spec, report)["passed"]
    write(tmp_path, "AndroidManifest.xml", "<broken")
    report = run_scan(tmp_path)
    assert report["coverage"]["android-manifest"] == "partial"
    assert not evaluate(spec, report)["passed"]


def test_offline_snapshot_and_evidence(tmp_path, no_network, capsys):
    root = tmp_path / "project"
    write(root, "requirements.txt", "Sample_demo==2.0\nother==1.0\n")
    write(
        root,
        "package-lock.json",
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {"node_modules/@example/demo": {"version": "3.0"}},
            }
        ),
    )
    feed = write(
        tmp_path,
        "feed.json",
        json.dumps([record(), dict(record(), id="TEST-OLD", withdrawn="2020-04-01")]),
    )
    out = tmp_path / "scan.json"
    assert (
        main(
            [
                "scan",
                str(root),
                "--advisories",
                str(feed),
                "--json-out",
                str(out),
                "--fail-on",
                "strong",
            ]
        )
        == 1
    )
    report = json.loads(out.read_text())
    assert report["coverage"]["offline-osv"] == "measured"
    assert len(report["findings"]) == 2
    assert all(
        "CVE-2099-12345" in f["standards"] and "OWASP-Top10:2025:A03" in f["standards"]
        for f in report["findings"]
    )
    assert (
        main(["verify-evidence", str(out), "--sha256", report["evidence"]["sha256"]])
        == 0
    )
    assert main(["verify-evidence", str(out), "--sha256", "0" * 64]) == 2
    report["findings"][0]["rule_id"] = "changed"
    out.write_text(json.dumps(report))
    assert main(["verify-evidence", str(out)]) == 2
    assert not no_network


def test_range_or_unpinned_or_unknown_ecosystem_stays_partial(tmp_path, no_network):
    root = tmp_path / "repo"
    r = record()
    r["affected"] = r["affected"][:1]
    r["affected"][0]["ranges"] = [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}
    ]
    write(root, "requirements.txt", "sample-demo==1.5\nother>=2\n-r outside.txt\n")
    write(
        root,
        "package-lock.json",
        '{"lockfileVersion":3,"packages":{"node_modules/other":{"version":"1"}}}',
    )
    feed = load_feed(write(tmp_path, "feed.json", json.dumps([r])))
    report = run_scan(root, feed=feed)
    assert report["coverage"]["offline-osv"] == "partial" and not report["findings"]
    assert not no_network


@pytest.mark.parametrize(
    "text", ["[]", '{"id":"X","id":"Y"}', '{"id":"A","affected":null}', "NaN", "{}"]
)
def test_bad_feed_fails_closed(tmp_path, text):
    assert (
        main(
            [
                "scan",
                str(tmp_path),
                "--advisories",
                str(write(tmp_path, "feed.json", text)),
            ]
        )
        == 2
    )


def test_public_sdk_and_resealed_inconsistent_reports(tmp_path):
    example = runpy.run_path(str(ROOT / "examples/adapter.py"))
    for files in ([], ["x.draft.md"], ["readme.md"]):
        result = example["review"](files)
        assert sdk.verify(result)["authenticated"] is False
    with pytest.raises(ValueError):
        example["review"](["../x.draft.md"])
    report = run_scan(SCENARIOS / "postgres-open-policy" / "project")
    assert sdk.verify(report)["consistent"]
    assert any("OWASP-Top10:2025:A01" in f["standards"] for f in report["findings"])
    report.pop("evidence")
    report["summary"]["findings"] = 0
    with pytest.raises(ValueError):
        sdk.verify(sdk.seal(report))


def test_static_map_links_and_html(tmp_path, no_network):
    root = tmp_path / "app"
    fixture(root)
    write(root, "docs/ACTORS.md", "- Customer -> EI-001")
    write(root, "api.py", '@app.get("/seats")\ndef get_seats():\n    return 1\n')
    write(root, "app/page.tsx", 'import { f } from "./data";\nfetch("/seats");\n')
    write(root, "app/data.ts", "export const f=1;")
    write(root, "db.sql", "create table seats (id int);")
    write(root, "Sample.swift", "struct Capacity: View {}")
    write(root, "<script>.py", "raise RuntimeError('NEVER_EXECUTE_OR_EXPORT')\n")
    write(root, ".env", "private=NEVER_EXECUTE_OR_EXPORT")
    html = tmp_path / "index.html"
    output = tmp_path / "map.json"
    assert (
        main(["map", str(root), "--html-out", str(html), "--json-out", str(output)])
        == 0
    )
    graph = json.loads(output.read_text())
    assert graph == build(root)
    assert {"decision", "data_store", "actor", "screen", "route", "test"} <= {
        n["kind"] for n in graph["nodes"]
    }
    assert {
        "test_reference",
        "implementation_reference",
        "declared_for",
        "literal_fetch_candidate",
        "depends_on",
    } <= {e["relation"] for e in graph["edges"]}
    assert graph["behaviour"] == "UNVERIFIED" and not graph["release_authoritative"]
    assert "<script>" not in html.read_text() and "&lt;script&gt;" in html.read_text()
    assert "NEVER_EXECUTE_OR_EXPORT" not in output.read_text() + html.read_text()
    assert main(["map", str(root), "--html-out", str(html)]) == 2


def test_line_shift_and_multiplicity():
    finding = dict(
        engine="example",
        source_path="a",
        kind="example",
        rule_id="DOC-1",
        subject="draft",
        line=2,
        confidence="weak",
    )
    moved = dict(finding, line=8)
    assert not additions([finding], [moved])
    assert additions([finding], [moved, finding]) == [finding]
    assert additions([finding], [dict(moved, confidence="strong")])


def test_intent_gate_uses_pinned_commits(tmp_path, no_network):
    fixture(tmp_path)
    base = commit(tmp_path)
    write(tmp_path, "notes.md", "update")
    good = commit(tmp_path)
    write(tmp_path, "seats.py", "seat_limit = 9\n")
    bad = commit(tmp_path)
    assert diff(tmp_path, base, good, require_intent=True)[1] == 0
    report, code = diff(tmp_path, base, bad, require_intent=True)
    assert code == 1 and "IMPLEMENTATION_CONFLICT" in report["constitution"]["issues"]
    assert main(["diff", str(tmp_path), "--since", "missing"]) == 2
    write(tmp_path, "AndroidManifest.xml", "<broken")
    partial = commit(tmp_path)
    assert diff(tmp_path, base, partial)[1] == 3


def test_action_real_entrypoint_and_unchanged_baseline(tmp_path):
    root = tmp_path / "repo"
    source = SCENARIOS / "postgres-open-policy/project/db/migrations/001_notes.sql"
    write(root, "README.md", "Synthetic")
    write(root, "berea_community.py", "raise RuntimeError('checkout import')")
    base = commit(root)
    write(root, "db.sql", source.read_text())
    head = commit(root)
    write(root, "db.sql", "\n" + source.read_text())
    moved = commit(root)
    for start, end, code in [(base, head, 1), (head, moved, 0), ("invalid", head, 2)]:
        env = dict(
            os.environ,
            GITHUB_WORKSPACE=str(root),
            GITHUB_OUTPUT=str(tmp_path / "results"),
            RUNNER_TEMP=str(tmp_path),
            BEREA_HEAD=end,
            BEREA_BASE=start,
            BEREA_INTENT="false",
            BEREA_LEVEL="moderate",
        )
        result = subprocess.run(
            [sys.executable, "-I", "-S", str(ROOT / "tools/action_compare.py")],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == code, (result.stdout, result.stderr)
    assert len((tmp_path / "results").read_text().splitlines()) == 2


def test_no_supported_inputs_cannot_clear_regression_gate(tmp_path):
    write(tmp_path, "README.md", "Sample")
    a = commit(tmp_path)
    write(tmp_path, "README.md", "Other sample")
    b = commit(tmp_path)
    result, code = diff(tmp_path, a, b)
    assert code == 3 and result["coverage_gaps"]


def test_auto_shape_matches_specific_adapters(tmp_path, no_network):
    write(tmp_path, "deploy", "#!/bin/sh\necho hello\n")
    write(tmp_path, "requirements-dev.txt", "fictional==1")
    write(tmp_path, ".github/workflows/test.yml", "name: synthetic")
    rows = {
        r["name"]
        for r in run_scan(tmp_path, analyzers=["auto"])["analyzers"]
        if r["applicable"]
    }
    assert {"shellcheck", "pip-audit", "actionlint"} <= rows
    assert not {"offline-osv", "yamllint"} & rows


def test_map_groups_only_declared_references(tmp_path, no_network):
    from berea_community.application_map import render

    fixture(tmp_path)
    graph = build(tmp_path)
    (flow,) = graph["intent_flows"]
    assert flow["missing_references"] == ["actors"]
    write(tmp_path, "docs/ACTORS.md", "- Driver -> EI-001\n- Visitor -> EI-002")
    graph = build(tmp_path)
    labels = {n["id"]: n["label"] for n in graph["nodes"]}
    (flow,) = graph["intent_flows"]
    assert not flow["missing_references"]
    assert [labels[k] for k in flow["actors"]] == ["Driver"]
    assert [labels[k] for k in flow["implementation"]] == ["seats.py"]
    assert [labels[k] for k in flow["tests"]] == ["test_seats.py"]
    assert labels[flow["decision"]] == "EI-001"
    assert "Review declared intent" in render(graph)
    assert graph["behaviour"] == "UNVERIFIED"


def test_map_lists_direct_dependencies_without_inheriting_links(tmp_path, no_network):
    from test_intent import INTENT

    from berea_community.intent_contract import DOCUMENT

    fixture(tmp_path)
    write(
        tmp_path,
        DOCUMENT,
        INTENT + "\n## EI-002 Groups\n- Depends on — EI-001\n"
        "## EI-003 App\n- Depends on — EI-002\n",
    )
    write(tmp_path, "docs/ACTORS.md", "- Driver -> EI-001")
    graph = build(tmp_path)
    labels = {node["id"]: node["label"] for node in graph["nodes"]}
    flows = {labels[item["decision"]]: item for item in graph["intent_flows"]}
    assert [labels[k] for k in flows["EI-003"]["dependencies"]] == ["EI-002"]
    assert not flows["EI-001"]["dependencies"]
    assert flows["EI-002"]["missing_references"] == ["actors", "implementation", "tests"]
    assert flows["EI-003"]["actors"] == []
    assert not no_network
