# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Adapters for specialist third-party analyzers.

Every adapter follows the same contract:

* the external tool is optional; if its executable is missing the adapter raises
  ``AnalyzerUnavailable`` and the orchestrator records an explicit deferral
  (a missing tool is a coverage gap, never a silent pass);
* adapters that must contact an advisory database raise ``AnalyzerUnavailable``
  unless the caller opted in to network use, because package names and versions
  leave the machine;
* tool output is normalized into Berea findings whose security conclusion is
  ``not-established``: a specialist-tool match is an observation, not proof;
* a tool that ran but produced unparseable output is an error, not a clean result.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from .findings import normalize_finding


class AnalyzerUnavailable(RuntimeError):
    """The analyzer cannot run here (tool missing or a required opt-in absent)."""


class AnalyzerOutputError(RuntimeError):
    """The tool ran but its output could not be interpreted."""


_SHELL_SUFFIXES = {".sh", ".bash", ".ksh"}
_SHELL_SHEBANG = re.compile(rb"^#!\s*\S*(?:/|env\s+)(?:ba|k|da)?sh\b")
_PINNED_LINE = re.compile(r"^[A-Za-z0-9_.\-]+(\[[A-Za-z0-9_.,\-\s]+\])?\s*==\s*[^\s;#]+")
_YAMLLINT_LINE = re.compile(r"^(?P<path>.+?):(?P<line>\d+):(?P<col>\d+): \[(?P<level>\w+)\] (?P<message>.*?)(?: \((?P<rule>[\w\-]+)\))?$")
_YAMLLINT_CONFIG = (
    "{extends: relaxed, rules: {line-length: disable, key-duplicates: enable, "
    "anchors: {forbid-undeclared-aliases: true}, empty-values: disable}}"
)

_PYRIGHT_UNRESOLVED = {"reportMissingImports", "reportMissingModuleSource"}

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def tool_path(name: str) -> str | None:
    return shutil.which(name)


def _require(name: str) -> str:
    exe = tool_path(name)
    if exe is None:
        raise AnalyzerUnavailable(f"{name} executable not available")
    return exe


def _run(command: list[str], *, cwd: Path, timeout_seconds: int, runner: Runner | None = None, env: dict[str, str] | None = None):
    # These tools parse repository files and are not asked to execute repository code (pip-audit runs with --disable-pip --no-deps,
    # npm audit with --package-lock-only --ignore-scripts and a pinned registry). File targets are passed as ./path so a
    # repository file name can never be parsed as a command-line option.
    try:
        extra = {"env": env} if env is not None else {}
        if runner is not None:
            return runner(command, cwd=str(cwd), capture_output=True, text=True, check=False, timeout=timeout_seconds, **extra)
        return subprocess.run(command, cwd=str(cwd), capture_output=True, text=True, check=False, timeout=timeout_seconds, **extra)
    except subprocess.TimeoutExpired as exc:
        raise AnalyzerOutputError(f"{command[0]} timed out after {timeout_seconds}s") from exc


def _json(text: str, tool: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise AnalyzerOutputError(f"{tool} produced unparseable JSON output") from exc


def _result(tool: str, targets: list[str], findings: list[dict[str, Any]], *, limitations: list[str], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    findings = list({str(f["finding_id"]): f for f in findings}.values())  # one tool can report the same advisory twice
    value = {
        "tool": tool,
        "targets": targets,
        "findings": findings,
        "summary": {"targets": len(targets), "findings": len(findings)},
        "limitations": limitations,
        "security_conclusion": "not-established",
    }
    if extra:
        value.update(extra)
    return value


# ---------------------------------------------------------------------------
# Python dependency audit (pip-audit)
# ---------------------------------------------------------------------------

def python_requirement_files(root: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Return (auditable pinned files, skipped files with reasons)."""
    auditable: list[str] = []
    skipped: list[dict[str, str]] = []
    for path in sorted(root.rglob("*.txt")):
        name = path.name.lower()
        if not (name.startswith("requirements") or name.startswith("constraints")):
            continue
        rel = str(path.relative_to(root))
        lines = [
            line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if any(line.startswith("-") for line in lines):
            skipped.append({"path": rel, "reason": "contains pip options (-r, -c, --index-url, ...); not audited because they can reference files or hosts outside the scan"})
            continue
        requirement_lines = lines
        if not requirement_lines:
            skipped.append({"path": rel, "reason": "no requirements declared"})
            continue
        unpinned = [line for line in requirement_lines if not _PINNED_LINE.match(line)]
        if unpinned:
            skipped.append({"path": rel, "reason": f"{len(unpinned)} requirement(s) are not pinned with =="})
            continue
        auditable.append(rel)
    return auditable, skipped


def run_python_dependency_audit(root: str | Path, *, allow_network: bool = False, timeout_seconds: int = 300, runner: Runner | None = None) -> dict[str, Any]:
    root_path = Path(root)
    targets, skipped = python_requirement_files(root_path)
    if not allow_network:
        raise AnalyzerUnavailable("dependency audit contacts an advisory database and requires explicit network opt-in")
    exe = _require("pip-audit")
    findings: list[dict[str, Any]] = []
    packages = 0
    for rel in targets:
        completed = _run(
            [exe, "-r", f"./{rel}", "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off"],
            cwd=root_path, timeout_seconds=timeout_seconds, runner=runner,
        )
        if completed.returncode not in (0, 1) or not completed.stdout.strip():
            raise AnalyzerOutputError(f"pip-audit failed for {rel}: {completed.stderr.strip()[-300:]}")
        payload = _json(completed.stdout, "pip-audit")
        for dependency in payload.get("dependencies", []):
            packages += 1
            for vuln in dependency.get("vulns", []):
                name, version = str(dependency.get("name")), str(dependency.get("version"))
                advisory = str(vuln.get("id"))
                findings.append(normalize_finding(
                    kind="dependency-advisory",
                    rule_id=advisory,
                    title=f"{name} {version} is affected by advisory {advisory}",
                    source_path=rel,
                    line=None,
                    subject=f"{name}=={version}",
                    evidence={
                        "package": name,
                        "installed_version": version,
                        "fix_versions": vuln.get("fix_versions", []),
                        "aliases": vuln.get("aliases", []),
                        "ecosystem": "pypi",
                    },
                    confidence="strong",
                    engine="pip-audit",
                    tags=["dependency-security"],
                ))
    return _result(
        "pip-audit", targets, findings,
        limitations=[
            "Only fully pinned requirements/constraints files are audited; unpinned manifests are listed as skipped.",
            "Transitive dependencies are audited only when they are pinned in the audited file.",
            "An advisory match does not establish that the vulnerable code path is reachable.",
        ],
        extra={"skipped_targets": skipped, "packages_audited": packages},
    )


# ---------------------------------------------------------------------------
# Node dependency audit (npm audit)
# ---------------------------------------------------------------------------

def run_node_dependency_audit(root: str | Path, *, allow_network: bool = False, timeout_seconds: int = 300, runner: Runner | None = None) -> dict[str, Any]:
    root_path = Path(root)
    lock_dirs = sorted({p.parent for p in root_path.rglob("package-lock.json")})
    skipped = [
        {"path": str(p.relative_to(root_path)), "reason": "no package-lock.json beside package.json"}
        for p in sorted(root_path.rglob("package.json")) if p.parent not in lock_dirs
    ]
    if not allow_network:
        raise AnalyzerUnavailable("dependency audit contacts an advisory database and requires explicit network opt-in")
    exe = _require("npm")
    findings: list[dict[str, Any]] = []
    targets: list[str] = []
    for directory in lock_dirs:
        rel = str((directory / "package-lock.json").relative_to(root_path))
        targets.append(rel)
        # Run in a fresh directory holding only the manifest and lockfile, so a repository
        # .npmrc (proxy, TLS, scoped registries) cannot steer the request.
        with tempfile.TemporaryDirectory(prefix="berea-npm-audit-") as isolated:
            for name in ("package.json", "package-lock.json"):
                source = directory / name
                if source.is_file() and not source.is_symlink():
                    shutil.copyfile(source, Path(isolated) / name)
            completed = _run(
                [exe, "audit", "--json", "--package-lock-only", "--ignore-scripts", "--registry=https://registry.npmjs.org/"],
                cwd=Path(isolated), timeout_seconds=timeout_seconds, runner=runner,
            )
        payload = _json(completed.stdout or "", "npm audit")
        if "error" in payload and "vulnerabilities" not in payload:
            raise AnalyzerOutputError(f"npm audit failed for {rel}: {str(payload['error'])[:300]}")
        for name, item in sorted((payload.get("vulnerabilities") or {}).items()):
            advisories = [via for via in item.get("via", []) if isinstance(via, dict)]
            rule = str(advisories[0].get("url") or advisories[0].get("source")) if advisories else f"npm:{name}"
            findings.append(normalize_finding(
                kind="dependency-advisory",
                rule_id=rule,
                title=f"{name} ({item.get('range')}) has a known {item.get('severity')} advisory",
                source_path=rel,
                line=None,
                subject=str(name),
                evidence={
                    "package": name,
                    "severity": item.get("severity"),
                    "range": item.get("range"),
                    "direct": item.get("isDirect"),
                    "fix_available": item.get("fixAvailable"),
                    "advisories": [{"title": a.get("title"), "url": a.get("url")} for a in advisories],
                    "ecosystem": "npm",
                },
                confidence="strong",
                engine="npm-audit",
                tags=["dependency-security"],
            ))
    return _result(
        "npm-audit", targets, findings,
        limitations=[
            "Only directories with a package-lock.json are audited.",
            "An advisory match does not establish that the vulnerable code path is reachable.",
        ],
        extra={"skipped_targets": skipped},
    )


# ---------------------------------------------------------------------------
# Shell (shellcheck)
# ---------------------------------------------------------------------------

def shell_files(root: Path) -> list[str]:
    found = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() in _SHELL_SUFFIXES:
            found.append(str(path.relative_to(root)))
            continue
        if path.suffix:
            continue
        try:
            with path.open("rb") as handle:
                head = handle.read(128)
        except OSError:
            continue
        if _SHELL_SHEBANG.match(head):
            found.append(str(path.relative_to(root)))
    return found


def run_shellcheck(root: str | Path, *, timeout_seconds: int = 300, runner: Runner | None = None) -> dict[str, Any]:
    root_path = Path(root)
    targets = shell_files(root_path)
    exe = _require("shellcheck")
    findings: list[dict[str, Any]] = []
    if targets:
        completed = _run([exe, "-f", "json", *[f"./{target}" for target in targets]], cwd=root_path, timeout_seconds=timeout_seconds, runner=runner)
        if completed.returncode not in (0, 1) and not completed.stdout.strip():
            raise AnalyzerOutputError(f"shellcheck failed: {completed.stderr.strip()[-300:]}")
        for item in _json(completed.stdout or "[]", "shellcheck"):
            code = f"SC{item.get('code')}"
            findings.append(normalize_finding(
                kind="shell-static-observation",
                rule_id=code,
                title=str(item.get("message")),
                source_path=str(item.get("file")).removeprefix("./"),
                line=item.get("line"),
                subject=code,
                evidence={"level": item.get("level"), "column": item.get("column")},
                confidence="strong" if item.get("level") == "error" else "moderate",
                engine="shellcheck",
                tags=["shell-safety"],
            ))
    return _result("shellcheck", targets, findings, limitations=["Shell scripts embedded in YAML, Dockerfiles or other languages are not analysed."])


# ---------------------------------------------------------------------------
# YAML configuration (yamllint)
# ---------------------------------------------------------------------------

def yaml_config_files(root: Path) -> list[str]:
    found = []
    for path in sorted(root.rglob("*")):
        if path.suffix.lower() not in {".yml", ".yaml"} or not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if rel.parts[:2] == (".github", "workflows"):
            continue  # workflows belong to actionlint
        found.append(str(rel))
    return found


def run_yaml_config_review(root: str | Path, *, timeout_seconds: int = 300, runner: Runner | None = None) -> dict[str, Any]:
    root_path = Path(root)
    targets = yaml_config_files(root_path)
    exe = _require("yamllint")
    findings: list[dict[str, Any]] = []
    if targets:
        completed = _run([exe, "-f", "parsable", "-d", _YAMLLINT_CONFIG, *[f"./{target}" for target in targets]], cwd=root_path, timeout_seconds=timeout_seconds, runner=runner)
        if completed.returncode not in (0, 1, 2):
            raise AnalyzerOutputError(f"yamllint failed: {completed.stderr.strip()[-300:]}")
        for line in completed.stdout.splitlines():
            match = _YAMLLINT_LINE.match(line.strip())
            if not match:
                if line.strip():
                    raise AnalyzerOutputError("yamllint produced an unrecognised output line")
                continue
            rule = match.group("rule") or "syntax"
            findings.append(normalize_finding(
                kind="configuration-observation",
                rule_id=f"yamllint:{rule}",
                title=match.group("message"),
                source_path=match.group("path").removeprefix("./"),
                line=int(match.group("line")),
                subject=rule,
                evidence={"level": match.group("level"), "column": int(match.group("col"))},
                confidence="strong" if match.group("level") == "error" else "weak",
                engine="yamllint",
                tags=["configuration"],
            ))
    return _result(
        "yamllint", targets, findings,
        limitations=[
            "Checks YAML syntax and structure (for example duplicate keys); it does not understand the semantics of any particular configuration schema.",
            "GitHub Actions workflows are excluded here and covered by actionlint.",
        ],
    )


def run_python_correctness(
    root: str | Path, tool: str, *, runner: Runner | None = None,
) -> dict[str, Any]:
    """Run a Python correctness checker and normalize its diagnostics."""
    root_path = Path(root).resolve()
    targets = sorted(p.relative_to(root_path).as_posix() for p in root_path.rglob("*.py"))
    if not targets:
        raise AnalyzerUnavailable("no Python source in the selected scope")

    executable = _require(tool)
    if tool == "ruff":
        args = ["check", "--isolated", "--no-cache", "--select", "F63,F7,F82,B", "--output-format", "json", "."]
    elif tool == "pyright":
        args = ["--outputjson", "."]
    else:
        raise ValueError(f"unsupported Python correctness tool: {tool}")

    completed = _run([executable, *args], cwd=root_path, timeout_seconds=180, runner=runner)
    if completed.returncode not in (0, 1):
        raise AnalyzerOutputError(f"{tool} failed with exit code {completed.returncode}")
    payload = _json(completed.stdout, tool)
    if tool == "pyright" and isinstance(payload, dict):
        payload = payload.get("generalDiagnostics")
    if not isinstance(payload, list) or (completed.returncode == 1 and not payload):
        raise AnalyzerOutputError(f"{tool} did not produce a valid diagnostic list")

    findings = []
    unresolved_imports = 0
    for item in payload:
        if tool == "pyright" and item.get("rule") in _PYRIGHT_UNRESOLVED:
            unresolved_imports += 1  # the dependency is not installed here; says nothing about the code
            continue
        if tool == "ruff":
            path, line = item["filename"], item["location"]["row"]
            rule, level = item.get("code") or "syntax", "warning"
        else:
            path, line = item["file"], item["range"]["start"]["line"] + 1
            rule, level = item.get("rule") or "type-check", item["severity"]
        source = (root_path / path).resolve()
        if not source.is_relative_to(root_path):
            raise AnalyzerOutputError(f"{tool} reported a diagnostic outside the scan scope")
        findings.append(normalize_finding(
            kind="source-correctness", rule_id=rule, title=item["message"],
            source_path=source.relative_to(root_path).as_posix(), line=line,
            subject=rule, evidence={"level": level}, confidence="moderate", engine=tool,
        ))
    return _result(tool, targets, findings, limitations=[
        "Diagnostics cover the selected source scope and the available type information.",
        *(["Diagnostics that only report an import that cannot be resolved here are counted, not reported; types behind those imports are unknown, so errors involving them are missed."] if tool == "pyright" else []),
    ], extra={"unresolved_import_diagnostics": unresolved_imports} if tool == "pyright" else None)


def run_actionlint(root: str | Path, *, runner: Runner | None = None) -> dict[str, Any]:
    root_path = Path(root).resolve()
    targets = sorted(
        p.relative_to(root_path).as_posix()
        for p in (root_path / ".github/workflows").glob("*")
        if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not targets:
        raise AnalyzerUnavailable("no GitHub Actions workflows in the selected scope")
    completed = _run(
        [_require("actionlint"), "-config-file", "/dev/null", "-shellcheck=", "-pyflakes=",
         "-format", "{{json .}}", *targets],
        cwd=root_path, timeout_seconds=120, runner=runner,
    )
    if completed.returncode not in (0, 1):
        raise AnalyzerOutputError(f"actionlint failed with exit code {completed.returncode}")
    payload = _json(completed.stdout, "actionlint") if completed.stdout.strip() else []
    if payload is None:
        payload = []
    if not isinstance(payload, list) or (completed.returncode == 1 and not payload):
        raise AnalyzerOutputError("actionlint did not produce a valid diagnostic list")
    findings = [
        normalize_finding(
            kind="workflow-correctness", rule_id=item["kind"], title=item["message"],
            source_path=item["filepath"], line=item["line"], subject=item["kind"],
            evidence={"column": item["column"]}, confidence="moderate", engine="actionlint",
        )
        for item in payload
    ]
    return _result("actionlint", targets, findings, limitations=[
        "Checks workflow definitions and expressions. Embedded shell and Python are outside this adapter.",
    ])
