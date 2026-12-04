# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Review of security response headers declared by a Next.js application.

For each directory holding a ``next.config.*`` file, the places a Next.js app
normally declares response headers are read as text: the config itself,
``middleware``/``proxy`` (also under ``src/``), ``vercel.json`` and a static
``public/_headers`` file. A header counts as declared when its name appears in
any of them. Nothing is imported or executed, so a header set by a CDN, a
reverse proxy or code elsewhere is not seen; every finding is weak for that
reason and should be settled by looking at a real response.

Rules
-----
NEXT-HDR-001  Security response headers are not declared
NEXT-HDR-002  Content-Security-Policy allows unsafe-eval or unsafe-inline
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .findings import normalize_finding
from .specialist_analyzers import AnalyzerUnavailable

_SKIP_DIRS = {"node_modules", ".next", ".git", "dist", "build", "out", ".vercel", ".turbo", "coverage"}
_CONFIG_NAMES = {f"next.config.{ext}" for ext in ("js", "mjs", "cjs", "ts", "mts")}
_CODE_EXT = ("ts", "js", "mjs", "tsx", "jsx")
_MAX_BYTES = 1_000_000

# header -> pattern that counts as declaring it
_HEADERS = {
    "Content-Security-Policy": re.compile(r"content-security-policy(?!-report-only)", re.I),
    "X-Content-Type-Options": re.compile(r"x-content-type-options", re.I),
    "X-Frame-Options or frame-ancestors": re.compile(r"x-frame-options|frame-ancestors", re.I),
    "Referrer-Policy": re.compile(r"referrer-policy", re.I),
    "Permissions-Policy": re.compile(r"permissions-policy", re.I),
    "Strict-Transport-Security": re.compile(r"strict-transport-security", re.I),
}
_UNSAFE = re.compile(r"'unsafe-(eval|inline)'")


def _config_files(root: Path) -> list[Path]:
    found = []
    for path in sorted(root.rglob("next.config.*")):
        rel = path.relative_to(root)
        if _SKIP_DIRS.intersection(rel.parts[:-1]) or path.name not in _CONFIG_NAMES or not path.is_file() or path.is_symlink():
            continue
        found.append(path)
    return found


def _read(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > _MAX_BYTES:
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def review_next_headers(root: str | Path) -> dict[str, Any]:
    root_path = Path(root).resolve()
    configs = _config_files(root_path)
    if not configs:
        raise AnalyzerUnavailable("no next.config file in the selected scope")
    findings: list[dict[str, Any]] = []
    apps = []
    seen_dirs: set[Path] = set()
    for config in configs:
        app_dir = config.parent
        if app_dir in seen_dirs:
            continue
        seen_dirs.add(app_dir)
        candidates = [config]
        for base in (app_dir, app_dir / "src"):
            candidates += [base / f"{stem}.{ext}" for stem in ("middleware", "proxy") for ext in _CODE_EXT]
        candidates += [app_dir / "vercel.json", app_dir / "public" / "_headers"]
        texts: dict[str, str] = {}
        for candidate in candidates:
            text = _read(candidate)
            if text is not None:
                texts[candidate.relative_to(root_path).as_posix()] = text
        rel_config = config.relative_to(root_path).as_posix()
        on_vercel = any(name.endswith("vercel.json") for name in texts) or (root_path / "vercel.json").is_file()
        declared = {name: sorted(path for path, text in texts.items() if pattern.search(text)) for name, pattern in _HEADERS.items()}
        missing = [name for name, where in declared.items() if not where]
        if on_vercel and "Strict-Transport-Security" in missing:
            missing.remove("Strict-Transport-Security")  # Vercel adds this header to every deployment itself
        report_only = any(re.search(r"content-security-policy-report-only", text, re.I) for text in texts.values())
        apps.append({"config": rel_config, "files_read": sorted(texts), "declared": {k: v for k, v in declared.items() if v}, "missing": missing})
        if missing:
            findings.append(normalize_finding(
                kind="web-configuration-observation", rule_id="NEXT-HDR-001",
                title="Security response headers are not declared: " + ", ".join(missing),
                source_path=rel_config, line=None, subject=app_dir.relative_to(root_path).as_posix() or ".",
                evidence={
                    "missing": missing, "files_read": sorted(texts),
                    "content_security_policy_report_only": report_only,
                    "note": "A header set by a CDN, a reverse proxy or code outside these files is not visible here; check a real response.",
                },
                confidence="weak", engine="berea-web-headers", standards=["CWE-693", "CWE-1021"] if "X-Frame-Options or frame-ancestors" in missing else ["CWE-693"],
                tags=["web-config"],
            ))
        for path, text in sorted(texts.items()):
            tokens = sorted({f"unsafe-{m.group(1)}" for m in _UNSAFE.finditer(text)})
            if tokens and re.search(r"content-security-policy|script-src|default-src", text, re.I):
                first = _UNSAFE.search(text)
                findings.append(normalize_finding(
                    kind="web-configuration-observation", rule_id="NEXT-HDR-002",
                    title="Content-Security-Policy allows " + " and ".join(tokens),
                    source_path=path, line=text.count("\n", 0, first.start()) + 1 if first else None, subject="Content-Security-Policy",
                    evidence={"tokens": tokens, "note": "Which directive carries the token, and whether it applies only in development, was not determined."},
                    confidence="weak", engine="berea-web-headers", standards=["CWE-693"], tags=["web-config"],
                ))

    by_rule: dict[str, int] = {}
    for finding in findings:
        by_rule[finding["rule_id"]] = by_rule.get(finding["rule_id"], 0) + 1
    return {
        "schema": "berea.next-header-review.v1",
        "applications": apps,
        "findings": findings,
        "summary": {"applications": len(apps), "findings": len(findings), "by_rule": dict(sorted(by_rule.items()))},
        "limitations": [
            "Text search of next.config, middleware/proxy, vercel.json and public/_headers. A header name in a comment counts as declared; a header assembled from variables, or set by a CDN, reverse proxy or route handler, is not seen.",
            "Whether a declared header applies to every route, and whether its value is strong, is not evaluated.",
            "Strict-Transport-Security is not reported as missing when a vercel.json is present, because Vercel sets it.",
            "This is not a response check; request the deployed site to confirm.",
        ],
        "security_conclusion": "not-established",
    }
