# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Offline exact-version screening against operator-supplied OSV JSON."""

import re
from collections import defaultdict

from . import sdk

PACKAGE = re.compile(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]{1,180}")
VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9!+_.-]{0,127}")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
PIN = re.compile(r"([a-zA-Z0-9_.-]+)\s*==\s*([^\s]+)(?:\s+#.*)?")
MAPPINGS = {"CWE-284": "A01", "CWE-693": "A02", "CWE-1021": "A02", "CWE-306": "A07"}


def map_standards(finding):
    refs = set(finding.get("standards", []))
    refs.update("OWASP-Top10:2025:" + v for k, v in MAPPINGS.items() if k in refs)
    finding["standards"] = sorted(refs)


def normal(eco, name):
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def load_feed(path):
    raw = sdk.read_json(path)
    records = raw if isinstance(raw, list) else [raw]
    if not 1 <= len(records) <= 25000:
        raise ValueError("nonempty bounded OSV snapshot required")
    index = defaultdict(list)
    ranges = set()
    ecosystems = set()
    ids = set()
    for record in records:
        key = record["id"]
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", key) or key in ids:
            raise ValueError("invalid advisory ID")
        ids.add(key)
        if record.get("withdrawn"):
            continue
        aliases = record.get("aliases", [])
        if not isinstance(aliases, list) or not isinstance(record["affected"], list):
            raise ValueError("invalid OSV lists")
        cves = sorted({a for a in [key, *aliases] if CVE.fullmatch(a)})
        for entry in record["affected"]:
            meta = entry["package"]
            eco, name = meta["ecosystem"], meta["name"]
            if eco not in ("npm", "PyPI"):
                continue
            if not PACKAGE.fullmatch(name):
                raise ValueError("invalid package")
            name = normal(eco, name)
            versions = entry.get("versions", [])
            if not isinstance(versions, list):
                raise ValueError("invalid versions")
            if entry.get("ranges") or not versions:
                ranges.add((eco, name))
            for version in set(versions):
                if not VERSION.fullmatch(version):
                    raise ValueError("invalid version")
                index[eco, name, version].append((key, cves))
                ecosystems.add(eco)
    if not index:
        raise ValueError("snapshot needs explicit PyPI or npm affected versions")
    return dict(
        index=index, ranges=ranges, ecosystems=ecosystems, sha256=sdk.digest(raw)
    )


def packages(path):
    if path.name == "package-lock.json":
        lock = sdk.read_json(path, 8_000_000)
        items = lock.get("packages")
        if lock.get("lockfileVersion") not in (2, 3) or not isinstance(items, dict):
            raise ValueError("unsupported lockfile")
        for location, item in items.items():
            if not location:
                continue
            if "node_modules/" not in location or not isinstance(item, dict):
                yield None
                continue
            yield (
                "npm",
                item.get("name", location.rsplit("node_modules/", 1)[1]),
                item.get("version"),
                None,
            )
    else:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match = PIN.fullmatch(line.strip())
            yield ("PyPI", *match.groups(), number) if match else None


def audit(root, feed):
    findings = {}
    checked = skipped = 0
    targets = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name not in (
            "requirements.txt",
            "package-lock.json",
        ):
            continue
        rel = path.relative_to(root).as_posix()
        targets.append(rel)
        if len(targets) > 512:
            raise ValueError("manifest limit exceeded")
        try:
            if path.stat().st_size > 8_000_000:
                raise ValueError("oversize manifest")
            entries = list(packages(path))
        except (OSError, ValueError, AttributeError, RecursionError):
            skipped += 1
            continue
        for row in entries:
            if checked + skipped >= 100000:
                raise ValueError("package limit exceeded")
            if (
                not row
                or not isinstance(row[1], str)
                or not PACKAGE.fullmatch(row[1])
                or not isinstance(row[2], str)
                or not VERSION.fullmatch(row[2])
                or row[0] not in feed["ecosystems"]
            ):
                skipped += 1
                continue
            eco, raw_name, version, line = row
            name = normal(eco, raw_name)
            checked += 1
            if (eco, name) in feed["ranges"]:
                skipped += 1
            for key, cves in feed["index"].get((eco, name, version), ()):
                subject = f"{eco}:{name}@{version}"
                signature = (rel, line, key, subject)
                if signature in findings:
                    continue
                if len(findings) >= 5000:
                    raise ValueError("match limit exceeded")
                findings[signature] = sdk.normalize_finding(
                    kind="dependency-advisory",
                    rule_id=key,
                    title="Exact version listed in offline advisory",
                    source_path=rel,
                    line=line,
                    subject=subject,
                    confidence="strong",
                    engine="offline-osv",
                    standards=["OWASP-Top10:2025:A03", *cves],
                    evidence={"cves": cves, "snapshot_sha256": feed["sha256"]},
                )
    return dict(
        findings=list(findings.values()),
        packages_audited=checked,
        partial=bool(skipped),
        summary=dict(
            targets=len(targets),
            packages=checked,
            unresolved=skipped,
            findings=len(findings),
        ),
        limitations=[
            "Exact pins and explicit affected versions only. Unsupported ranges and inputs remain unresolved.",
            "The supplied snapshot can be stale or incomplete. A match does not establish reachability.",
        ],
    )
