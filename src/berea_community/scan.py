# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Run a local, deterministic scan and assemble an evidence report.

The scan does not execute code from the scanned repository. It works on a private
snapshot of the source:

* working-tree mode copies regular files into a temporary directory. Symbolic
  links, special files, oversized files and the ``.git`` directory are recorded
  as skipped, never followed or copied, so no analyzer can read outside the
  scanned tree through a link;
* pinned-commit mode materialises the blobs of one commit (see ``scan_source``).

Built-in analyzers are pure Python and always run. Third-party command-line
analyzers run only when the caller opts in, and only those present on ``PATH``;
a missing tool is reported as ``unavailable``, never as a clean result. The two
dependency-advisory audits contact public advisory databases and therefore
require a separate opt-in (``--allow-network``). That flag selects analyzers;
it is not network isolation. Third-party tools are separate programs that Berea
does not sandbox and whose own network use it cannot prevent.

In working-tree mode no program at all is started unless third-party tools are
enabled; pinned-commit mode starts ``git`` with hardened options.

Every finding is an observation with ``security_conclusion = not-established``.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from . import __version__, advisory, sdk
from .android_manifest_review import review_android_manifests
from .framework_discovery import discover_framework_surfaces
from .ios_config_review import review_ios_configuration
from .language_discovery import discover_language_dependencies
from .postgres_policy_review import review_postgres_policies
from .scan_source import ScanSourceError, scan_source, working_tree_state
from .specialist_analyzers import (
    _SHELL_SHEBANG,
    _SHELL_SUFFIXES,
    AnalyzerOutputError,
    AnalyzerUnavailable,
    run_actionlint,
    run_node_dependency_audit,
    run_python_correctness,
    run_python_dependency_audit,
    run_shellcheck,
    run_yaml_config_review,
    tool_path,
)
from .swift_source_review import review_swift_source
from .web_header_review import review_next_headers

REPORT_SCHEMA = sdk.REPORT_SCHEMA
CONFIDENCE_ORDER = sdk.LEVELS


class ScanError(RuntimeError):
    """The scan could not be performed (bad input or a resource limit was hit)."""


# name -> (kind, executable or None, callable(root, runner) -> result)
Analyzer = tuple[str, str | None, Callable[[Path, Any], dict[str, Any]]]

ANALYZERS: dict[str, Analyzer] = {
    "postgres-policy": (
        "builtin",
        None,
        lambda root, runner: review_postgres_policies(root),
    ),
    "swift-source": ("builtin", None, lambda root, runner: review_swift_source(root)),
    "android-manifest": (
        "builtin",
        None,
        lambda root, runner: review_android_manifests(root),
    ),
    "ios-config": (
        "builtin",
        None,
        lambda root, runner: review_ios_configuration(root),
    ),
    "next-headers": ("builtin", None, lambda root, runner: review_next_headers(root)),
    "offline-osv": ("snapshot", None, advisory.audit),
    "shellcheck": (
        "external",
        "shellcheck",
        lambda root, runner: run_shellcheck(root, runner=runner),
    ),
    "yamllint": (
        "external",
        "yamllint",
        lambda root, runner: run_yaml_config_review(root, runner=runner),
    ),
    "ruff": (
        "external",
        "ruff",
        lambda root, runner: run_python_correctness(root, "ruff", runner=runner),
    ),
    "pyright": (
        "external",
        "pyright",
        lambda root, runner: run_python_correctness(root, "pyright", runner=runner),
    ),
    "actionlint": (
        "external",
        "actionlint",
        lambda root, runner: run_actionlint(root, runner=runner),
    ),
    "pip-audit": (
        "network",
        "pip-audit",
        lambda root, runner: run_python_dependency_audit(
            root, allow_network=True, runner=runner
        ),
    ),
    "npm-audit": (
        "network",
        "npm",
        lambda root, runner: run_node_dependency_audit(
            root, allow_network=True, runner=runner
        ),
    ),
}

GLOBAL_LIMITATIONS = [
    "Static analysis of repository files only. Berea did not build, install or execute repository code; enabled third-party tools are separate programs with their own behaviour.",
    "Every finding is an observation to verify, not proof of a vulnerability; no finding means only that these rules did not match.",
    "Built-in analyzers are pattern and model based, without whole-program control or data flow.",
    "Third-party analyzers are separate programs with their own behaviour and licences; Berea does not sandbox them.",
]


# Which file shapes make an analyzer worth running. Used only by ``--analyzers auto``; explicit and default selection are unchanged.
APPLICABILITY: dict[str, tuple[str, ...]] = {
    "postgres-policy": (".sql", "supabase-config"),
    "swift-source": (".swift",),
    "android-manifest": ("androidmanifest.xml",),
    "ios-config": (".entitlements", "info.plist", "project.yml", "project.yaml"),
    "next-headers": (
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "next.config.mts",
        "next.config.cjs",
    ),
    "offline-osv": ("requirements.txt", "package-lock.json"),
    "shellcheck": tuple(_SHELL_SUFFIXES) + ("shell-script",),
    "yamllint": (".yml", ".yaml"),
    "ruff": (".py",),
    "pyright": (".py",),
    "actionlint": (".github/workflows/",),
    "pip-audit": ("pinned-text-candidate",),
    "npm-audit": ("package-lock.json", "package.json"),
}


def applicable_analyzers(snapshot: Path) -> list[str]:
    """Input shapes in the same bounded, materialised tree used for scanning."""
    seen = set()
    for path in snapshot.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        name = path.name.lower()
        seen.add(name)
        if path.suffix.lower() not in {".yml", ".yaml"} or path.relative_to(
            snapshot
        ).parts[:2] != (".github", "workflows"):
            seen.add(path.suffix.lower())
        rel = path.relative_to(snapshot).as_posix()
        if not path.suffix:
            with path.open("rb") as file:
                if _SHELL_SHEBANG.match(file.read(128)):
                    seen.add("shell-script")
        if name.endswith("info.plist"):
            seen.add("info.plist")
        if rel.startswith("supabase/functions/") or rel == "supabase/config.toml":
            seen.add("supabase-config")
        if rel.startswith(".github/workflows/") and path.suffix in {".yml", ".yaml"}:
            seen.add(".github/workflows/")
        if name.startswith(("requirements", "constraints")) and name.endswith(".txt"):
            seen.add("pinned-text-candidate")
    return [
        n
        for n, shapes in APPLICABILITY.items()
        if n in ANALYZERS and seen.intersection(shapes)
    ]


def measured_inputs(name, result):
    if name == "postgres-policy":
        sup = result["supabase"]
        return (
            result["model"]["sql_files"]
            + int(sup["config_present"])
            + len(sup["edge_functions"])
        )
    if name == "swift-source":
        return result["files_read"]
    if name in {"offline-osv", "pip-audit"}:
        return result["packages_audited"]
    field = {
        "android-manifest": "manifests",
        "ios-config": "files",
        "next-headers": "applications",
    }.get(name, "targets")
    return result["summary"][field]


def doctor(root, commit=None, feed=None):
    with materialise(root, commit=commit) as (snapshot, source):
        eligible = applicable_analyzers(snapshot)
    rows = analyzer_catalogue()
    for row in rows:
        row["applicable"] = row["name"] in eligible
        if row["kind"] == "snapshot":
            row["available"] = feed is not None
        row["state"] = (
            "no-matching-input"
            if not row["applicable"]
            else "missing-prerequisite"
            if not row["available"]
            else "opt-in-required"
            if row["executable"]
            else "ready"
        )
    return dict(
        schema="berea-community.doctor.v1",
        source=source,
        analyzers=rows,
        execution_performed=False,
        limitations=["PATH presence and file shapes only. No executable was probed."],
    )


def analyzer_catalogue() -> list[dict[str, Any]]:
    """Describe every analyzer and whether it could run on this machine."""
    rows = []
    for name, (kind, executable, _) in ANALYZERS.items():
        rows.append(
            {
                "name": name,
                "kind": kind,
                "executable": executable,
                "available": kind == "builtin"
                if executable is None
                else tool_path(executable) is not None,
                "requires": {
                    "builtin": "nothing",
                    "snapshot": "--advisories FILE",
                    "external": "--external-tools",
                    "network": "--external-tools --allow-network",
                }[kind],
            }
        )
    return rows


def _snapshot_working_tree(
    root: Path,
    target: Path,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    max_files: int,
) -> dict[str, Any]:
    skipped: list[dict[str, str]] = []
    copied = 0
    total = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(directory)
        rel_dir = current.relative_to(root)
        kept = []
        for name in sorted(dirnames):
            entry = current / name
            rel = (rel_dir / name).as_posix()
            if name == ".git":
                skipped.append(
                    {"path": rel, "reason": "version-control metadata not scanned"}
                )
            elif entry.is_symlink():
                skipped.append({"path": rel, "reason": "symlink not followed"})
            else:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            entry = current / name
            rel = (rel_dir / name).as_posix()
            if name == ".git":
                skipped.append(
                    {"path": rel, "reason": "version-control metadata not scanned"}
                )
                continue
            try:
                info = entry.lstat()
            except OSError as exc:
                skipped.append(
                    {"path": rel, "reason": f"unreadable ({type(exc).__name__})"}
                )
                continue
            if stat.S_ISLNK(info.st_mode):
                skipped.append({"path": rel, "reason": "symlink not followed"})
                continue
            if not stat.S_ISREG(info.st_mode):
                skipped.append({"path": rel, "reason": "not a regular file"})
                continue
            if info.st_size > max_file_bytes:
                skipped.append(
                    {"path": rel, "reason": f"larger than {max_file_bytes} bytes"}
                )
                continue
            copied += 1
            total += info.st_size
            if copied > max_files:
                raise ScanError(
                    f"scan scope has more than {max_files} files; narrow the path"
                )
            if total > max_total_bytes:
                raise ScanError(
                    f"scan scope exceeds {max_total_bytes} bytes; narrow the path"
                )
            destination = target / rel_dir / name
            try:
                # O_NOFOLLOW + fstat: a file swapped for a link after lstat is refused, not followed.
                descriptor = os.open(
                    entry,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0),
                )
                with os.fdopen(descriptor, "rb") as source:
                    opened = os.fstat(source.fileno())
                    if (
                        not stat.S_ISREG(opened.st_mode)
                        or opened.st_size > max_file_bytes
                    ):
                        raise OSError("file changed while being read")
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with destination.open("wb") as sink:
                        shutil.copyfileobj(source, sink)
            except OSError as exc:
                skipped.append(
                    {"path": rel, "reason": f"unreadable ({type(exc).__name__})"}
                )
                copied -= 1
                total -= info.st_size
    return {
        "files_materialized": copied,
        "bytes_materialized": total,
        "skipped": skipped,
    }


@contextmanager
def materialise(
    root: str | Path,
    *,
    commit: str | None = None,
    max_file_bytes: int = 20_000_000,
    max_total_bytes: int = 1_000_000_000,
    max_files: int = 200_000,
) -> Iterator[tuple[Path, dict[str, Any]]]:
    """Yield ``(private snapshot directory, source record)``."""
    root_path = Path(root)
    if not root_path.is_dir():
        raise ScanError("scan path is not a directory")
    root_path = root_path.resolve()
    if commit is not None:
        try:
            with scan_source(
                root_path,
                commit,
                max_file_bytes=max_file_bytes,
                max_files=max_files,
                max_total_bytes=max_total_bytes,
            ) as (directory, record):
                yield directory, record
        except ScanSourceError as exc:
            raise ScanError(str(exc)) from exc
        except OSError as exc:
            raise ScanError(
                f"could not materialise the commit ({type(exc).__name__})"
            ) from exc
        return
    record = working_tree_state(root_path)
    with tempfile.TemporaryDirectory(prefix="berea-community-snapshot-") as tmp:
        try:
            record.update(
                _snapshot_working_tree(
                    root_path,
                    Path(tmp),
                    max_file_bytes=max_file_bytes,
                    max_total_bytes=max_total_bytes,
                    max_files=max_files,
                )
            )
        except (OSError, RecursionError) as exc:
            raise ScanError(
                f"could not read the scan path ({type(exc).__name__})"
            ) from exc
        yield Path(tmp), record


def _tool_runner(
    home: Path, timeout_cap: int
) -> Callable[..., subprocess.CompletedProcess[str]]:
    """Launch third-party tools with a minimal environment and a time cap.

    Credentials and other variables in the caller's environment are not passed on.
    """
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
        "TMPDIR": str(home),
    }

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        kwargs["env"] = env
        kwargs["timeout"] = min(int(kwargs.get("timeout") or timeout_cap), timeout_cap)
        kwargs["stdin"] = subprocess.DEVNULL
        return subprocess.run(command, **kwargs)

    return run


def _inventory(root: Path) -> dict[str, Any]:
    languages = discover_language_dependencies(
        root, repository="scan", version="inventory"
    )
    surfaces = discover_framework_surfaces(root, repository="scan", version="inventory")
    by_language = Counter(
        str(node.attributes.get("language"))
        for node in languages.nodes
        if node.kind == "component" and node.attributes.get("language")
    )
    routes = sorted(node.label for node in surfaces.nodes if node.kind == "route")
    tables = sorted(node.label for node in surfaces.nodes if node.kind == "data_store")
    env_names = sorted(
        node.label
        for node in surfaces.nodes
        if node.attributes.get("kind") == "environment-variable"
    )
    return {
        "source_files_by_language": dict(sorted(by_language.items())),
        "external_imports": sum(
            1 for node in languages.nodes if node.kind == "external_dependency"
        ),
        "http_routes": routes[:500],
        "http_routes_total": len(routes),
        "sql_tables": tables[:500],
        "sql_tables_total": len(tables),
        "environment_variable_names": env_names[:500],
        "environment_variable_names_total": len(env_names),
        "limitations": [
            "Languages are counted by file extension for TypeScript, JavaScript, Swift, Kotlin, Java and C#.",
            "Routes are recognised for Python decorator frameworks and the Next.js app router only.",
            "Environment variable names are recorded; values are never read.",
        ],
    }


def _scrub(text: str, snapshot: Path) -> str:
    return text.replace(str(snapshot), "<scan-root>")


def run_scan(
    root: str | Path,
    *,
    commit: str | None = None,
    analyzers: list[str] | None = None,
    external_tools: bool = False,
    allow_network: bool = False,
    tool_timeout_seconds: int = 300,
    feed: dict | None = None,
) -> dict[str, Any]:
    """Scan ``root`` and return a report dictionary (see ``REPORT_SCHEMA``)."""
    auto = analyzers == ["auto"]
    if analyzers is not None and not auto:
        unknown = sorted(set(analyzers) - set(ANALYZERS))
        if unknown:
            raise ScanError(f"unknown analyzer(s): {', '.join(unknown)}")
    if allow_network and not external_tools:
        raise ScanError(
            "--allow-network applies to external tools; also pass --external-tools"
        )

    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    with (
        materialise(root, commit=commit) as (snapshot, source),
        tempfile.TemporaryDirectory(prefix="berea-community-tools-") as tool_home,
    ):
        runner = _tool_runner(Path(tool_home), tool_timeout_seconds)
        eligible = applicable_analyzers(snapshot)
        if auto:
            analyzers = eligible
        try:
            inventory = _inventory(snapshot)
        except (MemoryError, RecursionError, ValueError, OSError) as exc:
            inventory = {
                "error": f"inventory could not be built ({type(exc).__name__}); analyzers still ran"
            }
        for name, (kind, executable, run) in ANALYZERS.items():
            entry: dict[str, Any] = {
                "name": name,
                "kind": kind,
                "applicable": name in eligible,
            }
            if analyzers is not None and name not in analyzers:
                entry.update(status="not-selected")
            elif kind == "snapshot" and feed is None:
                entry.update(status="not-enabled", reason="requires --advisories FILE")
            elif kind == "external" and not external_tools:
                entry.update(
                    status="not-enabled",
                    reason="third-party tools run only with --external-tools",
                )
            elif kind == "network" and not (external_tools and allow_network):
                entry.update(
                    status="not-enabled",
                    reason="contacts a public advisory database; requires --external-tools --allow-network",
                )
            else:
                try:
                    result = run(snapshot, feed if kind == "snapshot" else runner)
                    inputs = measured_inputs(name, result)
                    partial = bool(
                        result.get("partial")
                        or result.get("unparsed_files")
                        or result.get("skipped_targets")
                        or result.get("files_unavailable")
                        or result.get("supabase", {}).get("config_error")
                    )
                    for f in result["findings"]:
                        advisory.map_standards(f)
                        sdk.validate_finding(f)
                except AnalyzerUnavailable as exc:
                    entry.update(
                        status="unavailable", reason=_scrub(str(exc), snapshot)
                    )
                except (
                    AnalyzerOutputError,
                    OSError,
                    ValueError,
                    subprocess.SubprocessError,
                ) as exc:
                    entry.update(
                        status="error",
                        reason=_scrub(f"{type(exc).__name__}: {exc}", snapshot)[:500],
                    )
                except Exception as exc:  # an input that crashes one analyzer must not hide the others' results
                    entry.update(
                        status="error",
                        reason=f"analyzer crashed ({type(exc).__name__})",
                    )
                else:
                    entry.update(
                        status="ran",
                        engine=executable or name,
                        summary=result.get("summary"),
                        limitations=result.get("limitations", []),
                        inputs=inputs,
                        partial=partial,
                    )
                    if result.get("unparsed_files"):
                        entry["unparsed_files"] = result["unparsed_files"]
                    findings.extend(result.get("findings", []))
            results.append(entry)

    findings = sorted(
        {str(f["finding_id"]): f for f in findings}.values(),
        key=lambda f: (
            str(f["source_path"]),
            f["line"] or 0,
            str(f["rule_id"]),
            str(f["finding_id"]),
        ),
    )
    return sdk.seal(
        {
            "schema": REPORT_SCHEMA,
            "tool": {"name": "berea-community", "version": __version__},
            "options": {
                "commit": commit,
                "analyzers": analyzers,
                "external_tools": external_tools,
                "allow_network": allow_network,
            },
            "source": source,
            "inventory": inventory,
            "analyzers": results,
            "findings": findings,
            "summary": sdk.summary(results, findings),
            "advisory_snapshot_sha256": feed["sha256"] if feed else None,
            "limitations": GLOBAL_LIMITATIONS,
            "security_conclusion": "not-established",
        }
    )


def findings_at_or_above(report: dict[str, Any], level: str) -> list[dict[str, Any]]:
    threshold = CONFIDENCE_ORDER[level]
    return [
        f
        for f in report["findings"]
        if CONFIDENCE_ORDER.get(str(f.get("confidence")), 0) >= threshold
    ]
