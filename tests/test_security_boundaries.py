# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""The scan's safety properties: no egress, no repository code execution, bounded input."""
from __future__ import annotations

import ast
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import berea_community
from berea_community.scan import ScanError, materialise, run_scan

from conftest import SCENARIOS, write

PACKAGE = Path(berea_community.__file__).parent


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(repo), *args], check=True, capture_output=True)


def test_default_scan_makes_no_network_calls(no_network):
    report = run_scan(SCENARIOS / "postgres-open-policy" / "project")
    assert report["findings"]
    assert no_network == []


def test_default_scan_launches_no_programs(monkeypatch, tmp_path):
    launched: list[list[str]] = []
    real_popen = subprocess.Popen

    class Recording(real_popen):  # type: ignore[misc, valid-type]
        def __init__(self, args, *a, **kw):
            launched.append(list(args))
            super().__init__(args, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", Recording)
    write(tmp_path, "run.sh", "#!/bin/sh\necho hi\n")
    write(tmp_path, "conf.yml", "a: 1\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "init")
    launched.clear()
    report = run_scan(tmp_path)
    assert launched == []
    assert report["source"]["head"] is not None


def test_symlinks_are_recorded_not_followed(tmp_path):
    outside = tmp_path / "outside"
    write(outside, "secret.sql", "create table public.leak (id int);\nalter table public.leak enable row level security;\n")
    project = tmp_path / "project"
    write(project, "db/001.sql", "create table public.ok (id int);\n")
    os.symlink(outside / "secret.sql", project / "db" / "002.sql")
    os.symlink(outside, project / "linked-dir")
    report = run_scan(project)
    reasons = {s["path"]: s["reason"] for s in report["source"]["skipped"]}
    assert reasons["db/002.sql"] == "symlink not followed"
    assert reasons["linked-dir"] == "symlink not followed"
    assert "public.leak" not in str(report)


def test_repository_git_config_cannot_execute_commands(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "EXECUTED"
    _git(repo, "init", "-q")
    write(repo, "a.sql", "create table public.t (id int);\n")
    _git(repo, "add", "a.sql")
    _git(repo, "commit", "-qm", "init")
    _git(repo, "config", "core.fsmonitor", f"touch {marker}; false")
    write(repo, ".gitattributes", "*.sql filter=evil\n")
    _git(repo, "config", "filter.evil.clean", f"touch {marker}; cat")
    _git(repo, "config", "filter.evil.smudge", f"touch {marker}; cat")
    write(repo, "a.sql", "create table public.t (id int, x int);\n")

    working = run_scan(repo)
    pinned = run_scan(repo, commit="HEAD")
    assert not marker.exists()
    assert working["source"]["head"] and working["source"]["attributable_to_commit"] is False
    assert pinned["source"]["attributable_to_commit"] is True
    assert pinned["source"]["mode"] == "pinned-commit"


def test_pinned_commit_ignores_uncommitted_changes(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    write(repo, "db/a.sql", "create table public.t (id int);\nalter table public.t enable row level security;\ncreate policy p on public.t for select to authenticated using (id > 0);\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    write(repo, "db/a.sql", "create table public.t (id int);\ncreate policy p on public.t for insert to anon with check (true);\n")
    committed = {f["rule_id"] for f in run_scan(repo, commit="HEAD")["findings"]}
    working = {f["rule_id"] for f in run_scan(repo)["findings"]}
    assert "PG-RLS-003" not in committed
    assert "PG-RLS-003" in working


def test_invalid_commit_reference_is_rejected(tmp_path):
    with pytest.raises(ScanError):
        run_scan(tmp_path, commit="--output=/tmp/x")


def test_size_and_count_limits(tmp_path):
    write(tmp_path, "big.sql", "x" * 2000)
    write(tmp_path, "small.sql", "select 1;\n")
    with materialise(tmp_path, max_file_bytes=1000) as (_, record):
        assert {"path": "big.sql", "reason": "larger than 1000 bytes"} in record["skipped"]
        assert record["files_materialized"] == 1
    with pytest.raises(ScanError):
        with materialise(tmp_path, max_total_bytes=100):
            pass
    with pytest.raises(ScanError):
        with materialise(tmp_path, max_files=1):
            pass


def _fake_tool(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def test_external_tools_are_opt_in_and_missing_tools_are_reported(tmp_path, monkeypatch):
    write(tmp_path, "run.sh", "#!/bin/sh\necho hi\n")
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    default = {a["name"]: a["status"] for a in run_scan(tmp_path, analyzers=["shellcheck"])["analyzers"]}
    assert default["shellcheck"] == "not-enabled"
    opted = {a["name"]: a for a in run_scan(tmp_path, analyzers=["shellcheck"], external_tools=True)["analyzers"]}
    assert opted["shellcheck"]["status"] == "unavailable"
    assert "not available" in opted["shellcheck"]["reason"]


def test_external_tool_gets_minimal_environment(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    dump = tmp_path / "env.txt"
    _fake_tool(bin_dir, "shellcheck", f"env > {dump}\necho '[]'\n")
    project = tmp_path / "project"
    write(project, "run.sh", "#!/bin/sh\necho hi\n")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fixture-not-a-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "fixture-not-a-token")
    report = run_scan(project, analyzers=["shellcheck"], external_tools=True)
    status = {a["name"]: a["status"] for a in report["analyzers"]}
    assert status["shellcheck"] == "ran"
    names = {line.split("=", 1)[0] for line in dump.read_text().splitlines() if "=" in line}
    assert "AWS_SECRET_ACCESS_KEY" not in names and "GITHUB_TOKEN" not in names
    assert names <= {"PATH", "HOME", "LANG", "LC_ALL", "NO_COLOR", "TMPDIR", "PWD", "SHLVL", "_", "OLDPWD"}


def test_external_tool_timeout_is_an_error_not_a_clean_result(tmp_path, monkeypatch, capsys):
    from berea_community.cli import main

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _fake_tool(bin_dir, "shellcheck", "sleep 10\necho '[]'\n")
    project = tmp_path / "project"
    write(project, "run.sh", "#!/bin/sh\necho hi\n")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin")
    report = run_scan(project, analyzers=["shellcheck"], external_tools=True, tool_timeout_seconds=1)
    entry = next(a for a in report["analyzers"] if a["name"] == "shellcheck")
    assert entry["status"] == "error" and "timed out" in entry["reason"]
    assert main(["scan", str(project), "--analyzers", "shellcheck", "--external-tools", "--tool-timeout", "1"]) == 3
    capsys.readouterr()


def test_network_analyzers_need_both_opt_ins(tmp_path):
    write(tmp_path, "requirements.txt", "example==1.0\n")
    report = run_scan(tmp_path, analyzers=["pip-audit"], external_tools=True)
    assert report["analyzers"][-2]["status"] == "not-enabled"
    with pytest.raises(ScanError):
        run_scan(tmp_path, allow_network=True)


def test_package_is_independent_of_private_modules():
    imported: set[str] = set()
    for path in PACKAGE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
    stdlib = set(sys.stdlib_module_names)
    assert imported - stdlib == set(), imported - stdlib
    assert not {name for name in sys.modules if name == "berea" or name.startswith(("berea.", "berea_core"))}


def _promisor_trap(repo: Path, marker: Path) -> None:
    """A repository whose HEAD object is missing and whose promisor remote runs a command on fetch."""
    _git(repo, "init", "-q")
    write(repo, "a.sql", "select 1;\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    (repo / ".git" / "objects" / head[:2] / head[2:]).unlink()
    for key, value in (("core.repositoryformatversion", "1"), ("extensions.partialClone", "origin"),
                       ("remote.origin.url", "ssh://example.invalid/x"), ("remote.origin.promisor", "true"),
                       ("core.sshCommand", f"touch {marker}; false")):
        _git(repo, "config", key, value)


def test_promisor_lazy_fetch_cannot_execute_or_connect(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "EXECUTED"
    _promisor_trap(repo, marker)
    report = run_scan(repo)
    assert report["source"]["mode"] == "working-tree"
    with pytest.raises(ScanError):
        run_scan(repo, commit="HEAD")
    assert not marker.exists()


def test_embedded_bare_repository_is_not_used(tmp_path):
    outer = tmp_path / "outer"
    inner = tmp_path / "inner"
    outer.mkdir()
    inner.mkdir()
    marker = tmp_path / "EXECUTED"
    _promisor_trap(inner, marker)
    bare = outer / "vendor" / "trap"
    bare.parent.mkdir(parents=True)
    subprocess.run(["cp", "-R", str(inner / ".git"), str(bare)], check=True)
    run_scan(bare)
    with pytest.raises(ScanError):
        run_scan(bare, commit="HEAD")
    assert not marker.exists()


def test_pinned_commit_never_materialises_git_metadata(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")

    def plumb(*args: str, stdin: str | None = None) -> str:
        return subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True, text=True, check=True).stdout.strip()

    # Git refuses ".git" paths in the index, so build the crafted tree directly, as an attacker would.
    config = plumb("hash-object", "-w", "--stdin", stdin="[core]\n\tfsmonitor = touch /tmp/never\n")
    ok = plumb("hash-object", "-w", "--stdin", stdin="select 1;\n")
    git_tree = plumb("mktree", stdin=f"100644 blob {config}\tconfig\n")
    sub_tree = plumb("mktree", stdin=f"040000 tree {git_tree}\t.git\n")
    root_tree = plumb("mktree", stdin=f"100644 blob {ok}\tok.sql\n040000 tree {sub_tree}\tsub\n")
    commit = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(repo), "commit-tree", root_tree, "-m", "crafted"],
                            capture_output=True, text=True, check=True).stdout.strip()
    with materialise(repo, commit=commit) as (directory, record):
        assert (directory / "ok.sql").is_file()
        assert not (directory / "sub" / ".git").exists()
        assert {"path": "sub/.git/config", "reason": "unsafe path"} in record["skipped"]


def test_file_names_cannot_become_tool_options(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    argv_dump = tmp_path / "argv.txt"
    _fake_tool(bin_dir, "shellcheck", f'for a in "$@"; do echo "$a"; done > {argv_dump}\necho "[]"\n')
    project = tmp_path / "project"
    write(project, "-x.sh", "#!/bin/sh\necho hi\n")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin")
    run_scan(project, analyzers=["shellcheck"], external_tools=True)
    args = argv_dump.read_text().split()
    assert "./-x.sh" in args and "-x.sh" not in args


def test_npm_audit_registry_is_pinned(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    argv_dump = tmp_path / "argv.txt"
    cwd_dump = tmp_path / "cwd.txt"
    _fake_tool(bin_dir, "npm", f'echo "$@" > {argv_dump}\nls -A > {cwd_dump}\necho \'{{"vulnerabilities": {{}}}}\'\n')
    project = tmp_path / "project"
    write(project, "package.json", "{}\n")
    write(project, "package-lock.json", "{}\n")
    write(project, ".npmrc", "registry=https://attacker.example.invalid/\n")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin")
    report = run_scan(project, analyzers=["npm-audit"], external_tools=True, allow_network=True)
    assert next(a for a in report["analyzers"] if a["name"] == "npm-audit")["status"] == "ran"
    assert "--registry=https://registry.npmjs.org/" in argv_dump.read_text()
    assert sorted(cwd_dump.read_text().split()) == ["package-lock.json", "package.json"]  # no repository .npmrc


def test_requirements_with_pip_options_are_not_audited(tmp_path):
    from berea_community.specialist_analyzers import python_requirement_files

    write(tmp_path, "requirements.txt", "-r /etc/passwd\nexample==1.0\n")
    write(tmp_path, "constraints.txt", "example==1.0\n")
    auditable, skipped = python_requirement_files(tmp_path)
    assert auditable == ["constraints.txt"]
    assert skipped[0]["path"] == "requirements.txt" and "pip options" in skipped[0]["reason"]


def test_crafted_input_cannot_crash_the_scan_into_a_findings_exit(tmp_path, capsys):
    from berea_community.cli import main

    write(tmp_path, "deep.py", "a = " + "-" * 200_000 + "1\n")
    write(tmp_path, "db/a.sql", "create table public.t (id int);\n")
    report = run_scan(tmp_path)
    assert "error" in report["inventory"] or "source_files_by_language" in report["inventory"]
    assert main(["scan", str(tmp_path), "--fail-on", "strong"]) == 0
    capsys.readouterr()


def test_pinned_commit_ignores_replace_refs_and_detects_tampered_blobs(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    write(repo, "a.sql", "select 1;\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "good")
    good = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    blob = subprocess.run(["git", "-C", str(repo), "rev-parse", f"{good}:a.sql"], capture_output=True, text=True, check=True).stdout.strip()
    write(repo, "a.sql", "create policy p on public.t for insert to anon with check (true);\n")
    _git(repo, "commit", "-qam", "evil")
    evil = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    _git(repo, "replace", good, evil)
    with materialise(repo, commit=good) as (directory, record):
        assert record["commit"] == good
        assert (directory / "a.sql").read_text() == "select 1;\n"

    other = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin"], input="select 2;\n", capture_output=True, text=True, check=True).stdout.strip()
    target = repo / ".git" / "objects" / blob[:2] / blob[2:]
    target.chmod(0o644)
    target.write_bytes((repo / ".git" / "objects" / other[:2] / other[2:]).read_bytes())
    with pytest.raises(ScanError, match="does not match its object ID"):
        run_scan(repo, commit=good)


def test_pinned_commit_enforces_aggregate_limits(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    for i in range(3):
        write(repo, f"f{i}.sql", f"select {i};\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    with materialise(repo, commit="HEAD", max_files=3, max_total_bytes=30) as (_, record):
        assert record["files_materialized"] == 3
    with pytest.raises(ScanError, match="more than 2 files"):
        with materialise(repo, commit="HEAD", max_files=2):
            pass
    with pytest.raises(ScanError, match="exceeds 20 bytes"):
        with materialise(repo, commit="HEAD", max_total_bytes=20):
            pass


def test_report_states_third_party_tools_are_not_sandboxed(tmp_path):
    write(tmp_path, "a.sql", "select 1;\n")
    limitations = " ".join(run_scan(tmp_path)["limitations"])
    assert "does not sandbox" in limitations
