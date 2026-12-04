# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Review of Apple entitlements, Info.plist transport exceptions and XcodeGen specs.

Reads declared configuration only. Property lists are parsed with ``plistlib``
(XML and binary); nothing is built, signed or executed. Xcode rewrites some
entitlements when it signs for distribution, and build settings can substitute
values, so a result here describes the source files, not the shipped binary.

Rules
-----
IOS-ATS-001    App Transport Security is disabled for all connections
IOS-ATS-002    App Transport Security is disabled for web views or media
IOS-ATS-003    A domain is allowed to load over cleartext HTTP
IOS-ATS-004    A domain exception lowers the TLS version or forward secrecy
IOS-ATS-005    Local-network connections are exempt from App Transport Security
IOS-ENT-001    get-task-allow is set (a debugger can attach)
IOS-ENT-002    Keychain or application identifier uses a wildcard
IOS-ENT-003    Associated domain uses developer or managed mode
IOS-ENT-004    App Sandbox is switched off (macOS)
IOS-ENT-005    Hardened Runtime protection is relaxed (macOS)
IOS-ENT-006    Temporary sandbox exception entitlement
IOS-ENT-007    Default file protection is NSFileProtectionNone
IOS-PLIST-001  The app's Documents directory is exposed to the Files app and Finder
IOS-PLIST-002  Custom URL schemes are registered
IOS-PLIST-003  A secret-like key holds a literal value in Info.plist
"""
from __future__ import annotations

import plistlib
import re
from pathlib import Path
from typing import Any

from .findings import normalize_finding
from .specialist_analyzers import AnalyzerUnavailable

_SKIP_DIRS = {"build", "DerivedData", "Pods", "Carthage", ".build", "node_modules", ".git", "SourcePackages", "vendor"}
_SKIP_SUFFIXES = (".xcarchive", ".app", ".dSYM", ".framework", ".xcframework", ".bundle", ".appex")
_VARIANT = re.compile(r"(?<![A-Za-z])(?:debug|uitests?|tests?|previews?|mocks?|samples?|examples?)(?![A-Za-z])|(?:Debug|UITests?|Tests?|Preview|Mock|Sample|Example)(?![a-z])")
_LOCAL_DOMAINS = {"localhost", "127.0.0.1", "::1", "10.0.2.2"}
_SECRET_KEY = re.compile(r"secret|password|passwd|private[_-]?key|service[_-]?role", re.I)
_BUILD_SETTING = re.compile(r"\$[({]")

_TITLES = {
    "IOS-ATS-001": "App Transport Security is disabled for all connections",
    "IOS-ATS-002": "App Transport Security is disabled for web views or media",
    "IOS-ATS-003": "A domain is allowed to load over cleartext HTTP",
    "IOS-ATS-004": "A domain exception lowers the TLS version or forward secrecy",
    "IOS-ATS-005": "Local-network connections are exempt from App Transport Security",
    "IOS-ENT-001": "get-task-allow is set, so a debugger can attach to the app",
    "IOS-ENT-002": "Keychain or application identifier uses a wildcard",
    "IOS-ENT-003": "Associated domain uses developer or managed mode",
    "IOS-ENT-004": "App Sandbox is switched off",
    "IOS-ENT-005": "Hardened Runtime protection is relaxed",
    "IOS-ENT-006": "Temporary sandbox exception entitlement is requested",
    "IOS-ENT-007": "Default file protection is NSFileProtectionNone",
    "IOS-PLIST-001": "The app's Documents directory is exposed to the Files app and Finder",
    "IOS-PLIST-002": "Custom URL schemes are registered",
    "IOS-PLIST-003": "A secret-like key holds a literal value in Info.plist",
}
_STANDARDS = {
    "IOS-ATS-001": ["CWE-319"], "IOS-ATS-002": ["CWE-319"], "IOS-ATS-003": ["CWE-319"], "IOS-ATS-004": ["CWE-326"],
    "IOS-ENT-001": ["CWE-489"], "IOS-ENT-007": ["CWE-311"], "IOS-PLIST-003": ["CWE-798"], "IOS-PLIST-002": ["CWE-939"],
}

# Hardened Runtime exceptions, with the confidence each is reported at.
_HARDENED_RUNTIME = {
    "com.apple.security.cs.disable-library-validation": "moderate",
    "com.apple.security.cs.allow-unsigned-executable-memory": "moderate",
    "com.apple.security.cs.allow-dyld-environment-variables": "moderate",
    "com.apple.security.cs.disable-executable-page-protection": "moderate",
    "com.apple.security.cs.debugger": "moderate",
    "com.apple.security.cs.allow-jit": "weak",
}

# Keys looked for, as `key: true`, in an XcodeGen spec. The spec is YAML and is matched by line, not parsed.
_SPEC_TRUE_KEYS = {
    "NSAllowsArbitraryLoads": ("IOS-ATS-001", "moderate"),
    "NSAllowsArbitraryLoadsInWebContent": ("IOS-ATS-002", "moderate"),
    "NSAllowsArbitraryLoadsForMedia": ("IOS-ATS-002", "moderate"),
    "NSExceptionAllowsInsecureHTTPLoads": ("IOS-ATS-003", "weak"),
    "NSAllowsLocalNetworking": ("IOS-ATS-005", "weak"),
    "get-task-allow": ("IOS-ENT-001", "moderate"),
    "com.apple.security.get-task-allow": ("IOS-ENT-001", "moderate"),
    "UIFileSharingEnabled": ("IOS-PLIST-001", "weak"),
    **{key: ("IOS-ENT-005", confidence) for key, confidence in _HARDENED_RUNTIME.items()},
}
_SPEC_LINE = re.compile(r"^\s*[\"']?([A-Za-z][\w.\-]*)[\"']?\s*:\s*[\"']?(true|yes|false|no)[\"']?\s*(?:#.*)?$", re.I)


def _candidate_files(root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    plists: list[Path] = []
    entitlements: list[Path] = []
    specs: list[Path] = []
    for path in sorted(root.rglob("*")):
        parts = path.relative_to(root).parts
        if _SKIP_DIRS.intersection(parts[:-1]) or any(part.endswith(_SKIP_SUFFIXES) for part in parts[:-1]):
            continue
        if not path.is_file() or path.is_symlink():
            continue
        name = path.name
        if name.endswith(".entitlements"):
            entitlements.append(path)
        elif name.endswith("Info.plist"):
            plists.append(path)
        elif name in {"project.yml", "project.yaml"}:
            specs.append(path)
    return plists, entitlements, specs


def _load(path: Path) -> tuple[dict[str, Any] | None, str, str | None]:
    data = path.read_bytes()
    text = "" if data.startswith(b"bplist") else data.decode("utf-8", errors="replace")
    try:
        value = plistlib.loads(data)
    except Exception as exc:  # plistlib raises several unrelated types on malformed input
        return None, text, f"not a readable property list ({type(exc).__name__})"
    if not isinstance(value, dict):
        return None, text, "top level is not a dictionary"
    return value, text, None


def _line(text: str, key: str) -> int | None:
    position = text.find(f"<key>{key}</key>")
    return text.count("\n", 0, position) + 1 if position != -1 else None


def _variant(rel: str) -> str | None:
    match = _VARIANT.search(rel)
    return match.group(0).lower() if match else None


def _is_local(domain: str) -> bool:
    return domain in _LOCAL_DOMAINS or domain.endswith(".local") or domain.endswith(".localhost")


def review_ios_configuration(root: str | Path) -> dict[str, Any]:
    root_path = Path(root).resolve()
    plists, entitlements, specs = _candidate_files(root_path)
    if not (plists or entitlements or specs):
        raise AnalyzerUnavailable("no Info.plist, entitlements file or XcodeGen spec in the selected scope")
    findings: list[dict[str, Any]] = []
    unparsed: list[dict[str, str]] = []

    def add(rule: str, rel: str, line: int | None, subject: str, evidence: dict[str, Any], confidence: str) -> None:
        if _variant(rel):
            evidence = {**evidence, "variant": _variant(rel)}
            confidence = "weak"
        findings.append(normalize_finding(
            kind="apple-configuration-observation", rule_id=rule, title=_TITLES[rule], source_path=rel, line=line,
            subject=subject, evidence=evidence, confidence=confidence, engine="berea-ios-config",
            standards=_STANDARDS.get(rule), tags=["mobile-config"],
        ))

    for path in plists:
        rel = path.relative_to(root_path).as_posix()
        plist, text, problem = _load(path)
        if plist is None:
            unparsed.append({"path": rel, "reason": str(problem)})
            continue
        ats = plist.get("NSAppTransportSecurity")
        if isinstance(ats, dict):
            narrower = [k for k in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking") if k in ats]
            if ats.get("NSAllowsArbitraryLoads") is True:
                # When a narrower key is present, iOS 10 and later ignore the global switch.
                add("IOS-ATS-001", rel, _line(text, "NSAllowsArbitraryLoads"), "NSAllowsArbitraryLoads",
                    {"ignored_on_current_os_because_of": narrower}, "moderate" if narrower else "strong")
            for key in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
                if ats.get(key) is True:
                    add("IOS-ATS-002", rel, _line(text, key), key, {}, "moderate")
            if ats.get("NSAllowsLocalNetworking") is True:
                add("IOS-ATS-005", rel, _line(text, "NSAllowsLocalNetworking"), "NSAllowsLocalNetworking", {}, "weak")
            domains = ats.get("NSExceptionDomains")
            for domain, config in sorted(domains.items()) if isinstance(domains, dict) else []:
                if not isinstance(config, dict):
                    continue
                line = _line(text, domain)
                insecure = [k for k in ("NSExceptionAllowsInsecureHTTPLoads", "NSThirdPartyExceptionAllowsInsecureHTTPLoads", "NSTemporaryExceptionAllowsInsecureHTTPLoads") if config.get(k) is True]
                if insecure:
                    add("IOS-ATS-003", rel, line, str(domain),
                        {"keys": insecure, "includes_subdomains": config.get("NSIncludesSubdomains") is True, "local": _is_local(str(domain))},
                        "weak" if _is_local(str(domain)) else "moderate")
                tls = config.get("NSExceptionMinimumTLSVersion") or config.get("NSThirdPartyExceptionMinimumTLSVersion")
                weak_tls = isinstance(tls, str) and tls in {"TLSv1.0", "TLSv1.1"}
                no_fs = config.get("NSExceptionRequiresForwardSecrecy") is False or config.get("NSThirdPartyExceptionRequiresForwardSecrecy") is False
                if weak_tls or no_fs:
                    add("IOS-ATS-004", rel, line, str(domain),
                        {"minimum_tls": tls if weak_tls else None, "forward_secrecy_required": not no_fs},
                        "moderate" if weak_tls else "weak")
        shared = [k for k in ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace") if plist.get(k) is True]
        if shared:
            add("IOS-PLIST-001", rel, _line(text, shared[0]), shared[0], {"keys": shared}, "weak")
        schemes = sorted({
            str(scheme) for entry in plist.get("CFBundleURLTypes") or [] if isinstance(entry, dict)
            for scheme in entry.get("CFBundleURLSchemes") or [] if isinstance(scheme, str) and not _BUILD_SETTING.search(scheme)
        })
        if schemes:
            add("IOS-PLIST-002", rel, _line(text, "CFBundleURLTypes"), "CFBundleURLTypes",
                {"schemes": schemes, "note": "Any app can register the same scheme; a credential or sign-in callback delivered to it can be intercepted."}, "weak")
        for key, value in sorted(plist.items()):
            if isinstance(value, str) and value.strip() and _SECRET_KEY.search(key) and not _BUILD_SETTING.search(value):
                # The value itself is never recorded.
                add("IOS-PLIST-003", rel, _line(text, key), key, {"value_length": len(value)}, "moderate")

    for path in entitlements:
        rel = path.relative_to(root_path).as_posix()
        plist, text, problem = _load(path)
        if plist is None:
            unparsed.append({"path": rel, "reason": str(problem)})
            continue
        for key in ("get-task-allow", "com.apple.security.get-task-allow"):
            if plist.get(key) is True:
                add("IOS-ENT-001", rel, _line(text, key), key,
                    {"note": "Expected in a development build; an App Store build is re-signed without it."}, "moderate")
        for key in ("keychain-access-groups", "application-identifier", "com.apple.application-identifier"):
            value = plist.get(key)
            values = [value] if isinstance(value, str) else [v for v in value if isinstance(v, str)] if isinstance(value, list) else []
            wildcards = sorted(v for v in values if "*" in v)
            if wildcards:
                add("IOS-ENT-002", rel, _line(text, key), key, {"values": wildcards}, "moderate")
        domains = plist.get("com.apple.developer.associated-domains")
        modes = sorted(d for d in domains or [] if isinstance(d, str) and re.search(r"\?mode=(developer|managed)", d)) if isinstance(domains, list) else []
        if modes:
            add("IOS-ENT-003", rel, _line(text, "com.apple.developer.associated-domains"), "com.apple.developer.associated-domains",
                {"domains": modes, "note": "Developer mode fetches the association file directly from the server instead of Apple's CDN and is refused for App Store builds."}, "moderate")
        if plist.get("com.apple.security.app-sandbox") is False:
            add("IOS-ENT-004", rel, _line(text, "com.apple.security.app-sandbox"), "com.apple.security.app-sandbox", {}, "moderate")
        for key, confidence in _HARDENED_RUNTIME.items():
            if plist.get(key) is True:
                add("IOS-ENT-005", rel, _line(text, key), key, {}, confidence)
        for key in sorted(k for k in plist if k.startswith("com.apple.security.temporary-exception.")):
            add("IOS-ENT-006", rel, _line(text, key), key, {}, "moderate")
        if plist.get("com.apple.developer.default-data-protection") == "NSFileProtectionNone":
            add("IOS-ENT-007", rel, _line(text, "com.apple.developer.default-data-protection"), "com.apple.developer.default-data-protection", {}, "moderate")

    for path in specs:
        rel = path.relative_to(root_path).as_posix()
        for number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            match = _SPEC_LINE.match(raw)
            if not match:
                continue
            key, value = match.group(1), match.group(2).lower() in {"true", "yes"}
            evidence = {"source": "xcodegen-spec", "match": "line-pattern"}
            if value and key in _SPEC_TRUE_KEYS:
                rule, confidence = _SPEC_TRUE_KEYS[key]
                add(rule, rel, number, key, evidence, confidence)
            elif not value and key == "com.apple.security.app-sandbox":
                add("IOS-ENT-004", rel, number, key, evidence, "moderate")

    by_rule: dict[str, int] = {}
    for finding in findings:
        by_rule[finding["rule_id"]] = by_rule.get(finding["rule_id"], 0) + 1
    relative = lambda paths: [p.relative_to(root_path).as_posix() for p in paths]  # noqa: E731
    return {
        "schema": "berea.ios-config-review.v1",
        "info_plists": relative(plists),
        "entitlements": relative(entitlements),
        "xcodegen_specs": relative(specs),
        "findings": findings,
        "summary": {"files": len(plists) + len(entitlements) + len(specs), "findings": len(findings), "by_rule": dict(sorted(by_rule.items()))},
        "unparsed_files": unparsed,
        "partial": bool(unparsed),
        "limitations": [
            "Source files only. Xcode merges build settings and rewrites some entitlements when it signs, so the shipped binary can differ; inspect the signed app to confirm.",
            "An XcodeGen spec is matched line by line for known keys set to true or false; nested exception-domain settings in a spec are not interpreted.",
            "Info.plist values generated from INFOPLIST_KEY_ build settings in the Xcode project are not read.",
            "Whether an entitlement is justified by what the app does is not judged, and privacy purpose strings are not checked here.",
            "Files in debug, test, preview and sample paths are reported at weak confidence.",
        ],
        "security_conclusion": "not-established",
    }
