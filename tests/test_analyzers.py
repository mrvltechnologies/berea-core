# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Behaviour of the built-in analyzers on small synthetic inputs."""
from __future__ import annotations

import plistlib

import pytest

from berea_community.ios_config_review import review_ios_configuration
from berea_community.postgres_policy_review import review_postgres_policies, split_sql_statements
from berea_community.specialist_analyzers import AnalyzerUnavailable
from berea_community.swift_source_review import RULES, review_swift_source
from berea_community.web_header_review import review_next_headers

from conftest import write


def _rules(result):
    return {f["rule_id"] for f in result["findings"]}


def test_swift_secret_and_storage_rules(tmp_path):
    # Secret-shaped values are assembled at run time so this repository holds no secret-like literal.
    key = "AKIA" + "Q" * 16
    write(tmp_path, "App/Keys.swift", f'let awsKey = "{key}"\n// let ignored = "{key}"\n')
    write(tmp_path, "App/Store.swift", 'UserDefaults.standard.set(token, forKey: "authToken")\n')
    result = review_swift_source(tmp_path)
    assert {"BEREA-SWIFT-SECRET-001", "BEREA-SWIFT-STORAGE-001"} <= _rules(result)
    secret = [f for f in result["findings"] if f["rule_id"] == "BEREA-SWIFT-SECRET-001"]
    assert len(secret) == 1 and secret[0]["line"] == 1  # the commented line is not reported
    assert all(f["security_conclusion"] == "not-established" for f in result["findings"])


def test_swift_clean_file_has_no_findings(tmp_path):
    write(tmp_path, "App/View.swift", "import SwiftUI\nstruct V: View { var body: some View { Text(\"hi\") } }\n")
    assert review_swift_source(tmp_path)["findings"] == []


def test_swift_rule_ids_are_generic():
    assert all(rule.rule_id.startswith("BEREA-SWIFT-") for rule in RULES)
    assert "BEREA-SWIFT-PRIVACY-001" not in {rule.rule_id for rule in RULES}


def test_ios_transport_security_disabled(tmp_path):
    plist = {"CFBundleIdentifier": "org.example.fixture", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
    (tmp_path / "App").mkdir()
    (tmp_path / "App" / "Info.plist").write_bytes(plistlib.dumps(plist))
    result = review_ios_configuration(tmp_path)
    assert _rules(result) == {"IOS-ATS-001"}


def test_ios_review_is_unavailable_without_inputs(tmp_path):
    with pytest.raises(AnalyzerUnavailable):
        review_ios_configuration(tmp_path)


def test_next_headers_missing_and_present(tmp_path):
    write(tmp_path, "web/next.config.js", "module.exports = {}\n")
    assert _rules(review_next_headers(tmp_path)) == {"NEXT-HDR-001"}
    headers = ", ".join(f"'{h}'" for h in (
        "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
        "Permissions-Policy", "Strict-Transport-Security"))
    write(tmp_path, "web/next.config.js", f"const h = [{headers}]; module.exports = {{ headers: async () => h }}\n")
    assert _rules(review_next_headers(tmp_path)) == set()


def test_sql_splitter_respects_quotes_and_dollar_bodies():
    text = "select ';';\ncreate function f() returns int as $$ select 1; $$ language sql;\n-- c;\nselect 2;"
    statements = [s for _, s in split_sql_statements(text)]
    assert len(statements) == 3
    assert statements[1].startswith("create function")


def test_postgres_drop_policy_clears_finding(tmp_path):
    write(tmp_path, "db/001.sql", "create table public.t (id int);\nalter table public.t enable row level security;\n"
          "create policy open on public.t for insert to anon with check (true);\n")
    assert "PG-RLS-003" in _rules(review_postgres_policies(tmp_path))
    write(tmp_path, "db/002.sql", "drop policy open on public.t;\n"
          "create policy own on public.t for select to authenticated using (id > 0);\n")
    assert "PG-RLS-003" not in _rules(review_postgres_policies(tmp_path))


def test_auto_selects_only_applicable_analyzers(tmp_path, no_network):
    from berea_community.scan import run_scan
    (tmp_path / "a.swift").write_text("let x = 1\n", encoding="utf-8")
    report = run_scan(tmp_path, analyzers=["auto"])
    status = {a["name"]: a["status"] for a in report["analyzers"]}
    assert status["swift-source"] != "not-selected"
    assert status["postgres-policy"] == "not-selected"
    assert no_network == []
