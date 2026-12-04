# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Source-pattern review of Swift files.

These are line-level pattern rules. They have no AST, type or control-flow
knowledge, so each match is a hypothesis to verify (``not-established``) and the
absence of matches says nothing about the code. They cover recurring defect
classes in mobile apps: purchase verification, credential storage, transport
security, embedded secrets and errors silently converted into "nothing found".
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .findings import normalize_finding


@dataclass(frozen=True)
class SwiftRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    confidence: str
    tags: tuple[str, ...]
    standards: tuple[str, ...] = ()
    path_filter: re.Pattern[str] | None = None


_SENSITIVE_KEY = r"(?:token|secret|password|passwd|credential|api_?key|private_?key|session|jwt|bearer|refresh)"

RULES: tuple[SwiftRule, ...] = (
    SwiftRule(
        "BEREA-SWIFT-STOREKIT-001",
        "StoreKit payload is read without verification (unsafePayloadValue)",
        re.compile(r"\.unsafePayloadValue\b"),
        "strong", ("purchase-verification",), ("CWE-345",),
    ),
    SwiftRule(
        "BEREA-SWIFT-STOREKIT-002",
        "An unverified StoreKit result appears to be accepted",
        re.compile(r"case\s+\.unverified\s*\(\s*let\s+\w+\s*,\s*_\s*\)\s*:\s*(?:return\s+\w+|\w+\s*=\s*\w+|await\s+\w+\.finish)"),
        "moderate", ("purchase-verification",), ("CWE-345",),
    ),
    SwiftRule(
        "BEREA-SWIFT-STORAGE-001",
        "A credential-like value is written to UserDefaults instead of the Keychain",
        re.compile(rf"(?:UserDefaults\b[^\n]*\.set(?:Value)?\s*\([^\n]*forKey\s*:\s*[^\n]*{_SENSITIVE_KEY}|@AppStorage\s*\(\s*\"[^\"]*{_SENSITIVE_KEY}[^\"]*\")", re.I),
        "moderate", ("credential-storage",), ("CWE-312", "CWE-922"),
    ),
    SwiftRule(
        "BEREA-SWIFT-TLS-001",
        "Server trust is accepted without evaluation",
        re.compile(r"URLCredential\s*\(\s*trust\s*:\s*[^)]*serverTrust|\.performDefaultHandling\b.*//\s*insecure|SecTrustSetExceptions\s*\("),
        "moderate", ("transport-security",), ("CWE-295",),
    ),
    SwiftRule(
        "BEREA-SWIFT-TLS-002",
        "A cleartext http:// endpoint is embedded",
        re.compile(r"\"http://(?!localhost|127\.0\.0\.1|\[::1\]|10\.|192\.168\.|www\.w3\.org|www\.apple\.com/DTDs|schemas\.|ns\.adobe\.com|purl\.org)[^\"\s]+\""),
        "weak", ("transport-security",), ("CWE-319",),
    ),
    SwiftRule(
        "BEREA-SWIFT-SECRET-001",
        "A secret-shaped literal is embedded in source",
        re.compile(
            r"\"(?:sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_\-]{32,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}"
            r"|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9\-]{10,}|gh[pousr]_[A-Za-z0-9]{36,})"
        ),
        "strong", ("embedded-secret",), ("CWE-798",),
    ),
    SwiftRule(
        "BEREA-SWIFT-SECRET-002",
        "A Supabase service-role style JWT literal is embedded in source",
        re.compile(r"\"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]*(?:c2VydmljZV9yb2xl|InNlcnZpY2Vfcm9sZS)[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]{10,}\""),
        "strong", ("embedded-secret",), ("CWE-798",),
    ),
    SwiftRule(
        "BEREA-SWIFT-SECRET-003",
        "A credential-named constant is assigned a long literal",
        re.compile(rf"\b(?:let|var)\s+\w*{_SENSITIVE_KEY}\w*\s*(?::\s*String\s*)?=\s*\"[A-Za-z0-9+/_\-=.]{{24,}}\"", re.I),
        "weak", ("embedded-secret",), ("CWE-798",),
    ),
    SwiftRule(
        "BEREA-SWIFT-ERROR-001",
        "A thrown error is converted into an empty result (failure becomes indistinguishable from nothing found)",
        re.compile(r"\btry\?\s+[^\n]+\?\?\s*(?:\[\s*:?\s*\]|\"\"|nil\b|false\b|0\b)"),
        "weak", ("error-handling",), ("CWE-755",),
    ),
    SwiftRule(
        "BEREA-SWIFT-ERROR-002",
        "An error is caught and discarded",
        re.compile(r"\bcatch\s*\{\s*\}"),
        "weak", ("error-handling",), ("CWE-390",),
    ),
    SwiftRule(
        "BEREA-SWIFT-AUTH-001",
        "A bearer token is captured once in a stored constant (it will not follow session refresh)",
        re.compile(r"\blet\s+\w*(?:bearer|accessToken|authToken)\w*\s*(?::\s*String\??\s*)?=\s*[^\n]*(?:session\??\.accessToken|currentSession|access_token)", re.I),
        "weak", ("session-handling",), ("CWE-613",),
    ),
    SwiftRule(
        "BEREA-SWIFT-WEBVIEW-001",
        "A web view enables JavaScript bridges or file access from untrusted content",
        re.compile(r"allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs|javaScriptCanOpenWindowsAutomatically\s*=\s*true"),
        "weak", ("webview",), ("CWE-749",),
    ),
    SwiftRule(
        "BEREA-SWIFT-CRYPTO-001",
        "A broken hash is used (MD5/SHA-1)",
        re.compile(r"\bInsecure\.(?:MD5|SHA1)\b|\bCC_(?:MD5|SHA1)\s*\("),
        "weak", ("cryptography",), ("CWE-327",),
    ),
)


def review_swift_source(root: str | Path, *, max_file_bytes: int = 2_000_000) -> dict[str, Any]:
    root_path = Path(root)
    findings: list[dict[str, Any]] = []
    read = 0
    unavailable: list[dict[str, str]] = []
    for path in sorted(root_path.rglob("*.swift")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = str(path.relative_to(root_path))
        if path.stat().st_size > max_file_bytes:
            unavailable.append({"path": rel, "reason": "larger than the source size limit"})
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            unavailable.append({"path": rel, "reason": "not valid UTF-8"})
            continue
        read += 1
        in_block_comment = False
        for number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue
            if stripped.startswith("/*"):
                in_block_comment = "*/" not in stripped
                continue
            if stripped.startswith("//") or not stripped:
                continue
            for rule in RULES:
                if rule.path_filter and not rule.path_filter.search(rel):
                    continue
                if rule.pattern.search(line):
                    findings.append(normalize_finding(
                        kind="swift-source-pattern", rule_id=rule.rule_id, title=rule.title,
                        source_path=rel, line=number, subject=rule.rule_id,
                        evidence={"match_basis": "line-pattern", "requires_independent_validation": True},
                        confidence=rule.confidence, engine="berea-swift-source",
                        tags=list(rule.tags), standards=list(rule.standards),
                    ))
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_rule[finding["rule_id"]] = by_rule.get(finding["rule_id"], 0) + 1
    return {
        "schema": "berea.swift-source-review.v1",
        "files_read": read,
        "files_unavailable": unavailable,
        "rules": sorted(r.rule_id for r in RULES),
        "findings": findings,
        "summary": {"findings": len(findings), "by_rule": dict(sorted(by_rule.items()))},
        "limitations": [
            "Line-pattern rules only: no Swift AST, type resolution, control flow or reachability.",
            "No match does not mean the defect class is absent; a match is a hypothesis to verify.",
            "Info.plist, entitlements and build settings are not analysed.",
        ],
        "security_conclusion": "not-established",
    }
