# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Review of AndroidManifest.xml and network security configuration.

Reads the declared configuration only. The merged manifest that ships in an APK
also contains entries contributed by libraries and build variants, which are not
visible here; a clean result is not a statement about the built app.

Rules
-----
AND-MAN-001  application is debuggable
AND-MAN-002  application data backup is allowed (explicitly, or by default)
AND-MAN-003  cleartext network traffic is allowed
AND-MAN-004  component is exported without a permission
AND-MAN-005  component has an intent filter but does not declare android:exported
AND-MAN-006  exported content provider grants URI permissions
AND-NSC-001  network security config permits cleartext traffic
AND-NSC-002  network security config trusts user-installed certificates
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .findings import normalize_finding

_ANDROID = "{http://schemas.android.com/apk/res/android}"
_SKIP_DIRS = {"build", "node_modules", ".gradle", ".git", "intermediates"}
_COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
_RULE_TITLES = {
    "AND-MAN-001": "Application is marked debuggable",
    "AND-MAN-002": "Application data backup is allowed",
    "AND-MAN-003": "Cleartext network traffic is allowed for the whole application",
    "AND-MAN-004": "Component is exported without requiring a permission",
    "AND-MAN-005": "Component has an intent filter but does not declare android:exported",
    "AND-MAN-006": "Exported content provider grants URI permissions",
    "AND-NSC-001": "Network security configuration permits cleartext traffic",
    "AND-NSC-002": "Network security configuration trusts user-installed certificates",
}


def _files(root: Path, predicate) -> list[Path]:
    found = []
    for path in sorted(root.rglob("*.xml")):
        rel = path.relative_to(root)
        if _SKIP_DIRS.intersection(rel.parts[:-1]) or not path.is_file() or path.is_symlink():
            continue
        if predicate(path):
            found.append(path)
    return found


def _parse(path: Path) -> tuple[ElementTree.Element | None, str, str | None]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None, text, "document declares a DTD or entities; not parsed"
    try:
        return ElementTree.fromstring(text), text, None
    except ElementTree.ParseError as exc:
        return None, text, f"not well-formed XML: {exc}"


def _line(text: str, *needles: str) -> int | None:
    for needle in needles:
        if not needle:
            continue
        match = re.search(re.escape(needle), text)
        if match:
            return text.count("\n", 0, match.start()) + 1
    return None


def _flag(element: ElementTree.Element, name: str) -> str | None:
    value = element.get(_ANDROID + name)
    return value.strip().lower() if isinstance(value, str) else None


def _is_launcher(component: ElementTree.Element) -> bool:
    for intent_filter in component.findall("intent-filter"):
        actions = {a.get(_ANDROID + "name") for a in intent_filter.findall("action")}
        categories = {c.get(_ANDROID + "name") for c in intent_filter.findall("category")}
        if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
            return True
    return False


def review_android_manifests(root: str | Path) -> dict[str, Any]:
    root_path = Path(root).resolve()
    findings: list[dict[str, Any]] = []
    unparsed: list[dict[str, str]] = []
    manifests = _files(root_path, lambda p: p.name == "AndroidManifest.xml")

    def add(rule: str, rel: str, line: int | None, subject: str, evidence: dict[str, Any], confidence: str) -> None:
        findings.append(normalize_finding(
            kind="android-configuration-observation", rule_id=rule, title=_RULE_TITLES[rule], source_path=rel, line=line,
            subject=subject, evidence=evidence, confidence=confidence, engine="berea-android-manifest", tags=["mobile-config"],
        ))

    for path in manifests:
        rel = path.relative_to(root_path).as_posix()
        tree, text, problem = _parse(path)
        if tree is None:
            unparsed.append({"path": rel, "reason": str(problem)})
            continue
        # A debug or test source set is expected to be permissive; say so rather than hide it.
        variant = next((part for part in path.relative_to(root_path).parts if part in {"debug", "profile", "androidTest", "test"}), None)
        lowered = "weak" if variant else None
        application = tree.find("application")
        if application is not None:
            if _flag(application, "debuggable") == "true":
                add("AND-MAN-001", rel, _line(text, "android:debuggable"), "application", {"variant": variant}, lowered or "strong")
            backup = _flag(application, "allowBackup")
            if backup == "true":
                add("AND-MAN-002", rel, _line(text, "android:allowBackup"), "application", {"declared": True, "variant": variant}, lowered or "moderate")
            elif backup is None and not variant and path.parent.name == "main":
                add("AND-MAN-002", rel, _line(text, "<application"), "application", {"declared": False, "note": "android:allowBackup is not set; the platform default allows backup"}, "weak")
            if _flag(application, "usesCleartextTraffic") == "true":
                add("AND-MAN-003", rel, _line(text, "android:usesCleartextTraffic"), "application", {"variant": variant}, lowered or "strong")
            for tag in _COMPONENTS:
                for component in application.findall(tag):
                    name = component.get(_ANDROID + "name") or f"<unnamed {tag}>"
                    exported = _flag(component, "exported")
                    permission = component.get(_ANDROID + "permission") or (
                        component.get(_ANDROID + "readPermission") if tag == "provider" else None)
                    has_filter = component.find("intent-filter") is not None
                    line = _line(text, f'android:name="{name}"', name)
                    if exported == "true" and not permission and not _is_launcher(component):
                        add("AND-MAN-004", rel, line, name, {"component": tag, "has_intent_filter": has_filter, "variant": variant}, lowered or "moderate")
                    if exported is None and has_filter and not _is_launcher(component):
                        add("AND-MAN-005", rel, line, name, {"component": tag, "note": "exported by default before Android 12; a build targeting 31+ fails without it"}, lowered or "moderate")
                    if tag == "provider" and exported == "true" and _flag(component, "grantUriPermissions") == "true":
                        add("AND-MAN-006", rel, line, name, {"variant": variant}, lowered or "moderate")

    configs = _files(root_path, lambda p: p.parent.name == "xml" and "network" in p.name.lower())
    reviewed_configs = []
    for path in configs:
        rel = path.relative_to(root_path).as_posix()
        tree, text, problem = _parse(path)
        if tree is None:
            unparsed.append({"path": rel, "reason": str(problem)})
            continue
        if tree.tag != "network-security-config":
            continue
        reviewed_configs.append(rel)
        debug_only = {id(e) for overrides in tree.iter("debug-overrides") for e in overrides.iter()}
        for element in tree.iter():
            if element.get("cleartextTrafficPermitted", "").strip().lower() == "true":
                domains = [d.text for d in element.findall("domain") if d.text]
                scope = "base-config" if element.tag == "base-config" else "domain-config"
                local_only = bool(domains) and all(d in {"localhost", "10.0.2.2", "127.0.0.1"} for d in domains)
                add("AND-NSC-001", rel, _line(text, "cleartextTrafficPermitted"), scope,
                    {"scope": scope, "domains": domains}, "weak" if local_only else ("strong" if scope == "base-config" else "moderate"))
            if element.tag == "certificates" and element.get("src") == "user" and id(element) not in debug_only:
                add("AND-NSC-002", rel, _line(text, 'src="user"'), "certificates", {}, "moderate")

    by_rule: dict[str, int] = {}
    for finding in findings:
        by_rule[finding["rule_id"]] = by_rule.get(finding["rule_id"], 0) + 1
    return {
        "schema": "berea.android-manifest-review.v1",
        "manifests": [p.relative_to(root_path).as_posix() for p in manifests],
        "network_security_configs": reviewed_configs,
        "findings": findings,
        "summary": {"manifests": len(manifests), "findings": len(findings), "by_rule": dict(sorted(by_rule.items()))},
        "unparsed_files": unparsed,
        "partial": bool(unparsed),
        "limitations": [
            "Source manifests only. The merged manifest in a built APK also contains entries from libraries, build variants and manifest placeholders.",
            "Whether an exported component validates its callers in code is not examined.",
            "Findings in debug, profile and test source sets are reported at weak confidence.",
        ],
        "security_conclusion": "not-established",
    }
