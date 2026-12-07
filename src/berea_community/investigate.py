# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Bounded, local evidence discovery. Candidates are leads, not findings."""
from __future__ import annotations

import hashlib
import os
import re
from collections import Counter
from pathlib import Path
from time import monotonic
from typing import Any

from . import __version__
from .scan import ScanError, materialise

SCHEMA = "berea-community.investigation.v1"
SOURCE = {".py": "python", ".swift": "swift", ".js": "javascript", ".jsx": "javascript",
          ".ts": "typescript", ".tsx": "typescript", ".kt": "kotlin", ".kts": "kotlin",
          ".java": "java", ".cs": "csharp", ".sql": "sql", ".go": "go", ".rs": "rust",
          ".rb": "ruby", ".php": "php"}
DOCS = {".md", ".rst", ".txt"}
CONFIG = {".json", ".toml", ".yaml", ".yml"}
SECRET = re.compile(r"password|passwd|credential|secret|token|private[-_ ]?key|service[-_ ]?account|keystore", re.I)
DOC_NAME = re.compile(r"^(readme|architecture|requirements?|spec(?:ification)?|design|contract|adr)(?:$|[-_. ])", re.I)
STOP = set("a an the is are was were be been being of in on for to by with and or how what where which does do did it its this that can could should would when why from at as not only rather than instead other opposed".split())
DECL = re.compile(r"^\s*(?:(?:public|private|internal|static|final|export|const|readonly|protected|class|let|var)\s+)*(?:[A-Za-z_]\w*\s*(?::[^=]+)?\s*=(?!=)|(?:def|func|function|class|struct|enum)\s+\w+)")
BRANCH = re.compile(r"\b(?:if|guard|unless|switch|require|assert|throw|raise|return)\b")
CALL = re.compile(r"\b[A-Za-z_]\w*\s*\(")
STATE = re.compile(r"\b(?:save|load|persist|storage|cache|reset|restore|expiry|expires|database|state)\w*\b", re.I)
NEEDS = (
    ("intent", re.compile(r"\b(?:intended|requirements?|specification|contract|designed|documented)\b", re.I)),
    ("expected", re.compile(r"\b(?:tests?|expected|assertions?|regression)\b", re.I)),
    ("enforcement", re.compile(r"\b(?:enforc\w*|gated?|bypass|callers?|authoriz\w*|validat\w*|access)\b", re.I)),
    ("state", re.compile(r"\b(?:persist\w*|reset|restore|reinstall|expiry|renew\w*|state|offline)\b", re.I)),
    ("value", re.compile(r"\b(?:value|limit|threshold|constant|configuration|amount|default|quota)\b", re.I)),
)
PREFER = {
    "intent": {"document": 6, "test": 2},
    "expected": {"test": 6, "document": 2},
    "enforcement": {"branch": 6, "call": 4, "declaration": 1},
    "state": {"state": 6, "branch": 3, "declaration": 2},
    "value": {"declaration": 6, "configuration": 5, "document": 1},
    "general": {},
}
MAX_PATHS = 4096
MAX_FILE_BYTES = 256 * 1024
MAX_BYTES = 16 * 1024 * 1024
WINDOW = 12


def _terms(text: str) -> set[str]:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return {w for w in re.findall(r"[a-z][a-z0-9]*", text.lower())
            if len(w) >= 2 and w not in STOP}


CONTRAST = re.compile(r"\b(?:not just|rather than|instead of|other than|as opposed to)\s+([^,;:?)]*)", re.I)
CONTRAST_SPLIT = r"\bnot just\b|\brather than\b|\binstead of\b|\bother than\b|\bas opposed to\b"
HYPHENATED = re.compile(r"\b[A-Za-z]{3,}(?:-[A-Za-z]{3,})+\b")


def _facets(question: str) -> list[dict[str, Any]]:
    """Clauses of the question. A clause the question sets up as what it is *not* about ("... not just the paywall") is kept as a
    down-weighted contrast facet; a hyphenated phrase ("free-limit") names one concept whose parts should be found together."""
    contrast = [frozenset(_terms(m)) for m in CONTRAST.findall(question)]
    parts = re.split(r"[?;\n]+|\band\s+(?=(?:how|where|what|whether|why|when)\b)|" + CONTRAST_SPLIT, question, flags=re.I)
    clauses = [x.strip(" ,") for x in parts if x.strip(" ,")]
    if not clauses or len(clauses) > 8 or any(not _terms(x) for x in clauses):
        raise ScanError("provide 1–8 question clauses with searchable words")
    facets = []
    for i, clause in enumerate(clauses):
        terms = _terms(clause)
        facets.append({"id": i + 1, "question": clause,
                       "need": next((name for name, pattern in NEEDS if pattern.search(clause)), "general"),
                       "terms": terms, "contrast": any(terms <= c for c in contrast),
                       "concepts": [c for c in (_terms(h.replace("-", " ")) for h in HYPHENATED.findall(clause)) if len(c) >= 2]})
    return facets


def _file_kind(path: Path) -> str | None:
    parts = [p.lower() for p in path.parts]
    if any(p.startswith(".") or SECRET.search(p) or p in {"node_modules", "vendor", "dist", "build", "__pycache__"} for p in parts):
        return None
    suffix = path.suffix.lower()
    if suffix in DOCS:
        return "document" if "docs" in parts[:-1] or DOC_NAME.match(path.stem) else None
    if suffix in SOURCE:
        stem = path.stem.lower()
        return "test" if any(p in {"test", "tests", "__tests__", "spec", "specs"} for p in parts[:-1]) or stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec", "tests")) else "source"
    if suffix in CONFIG:
        return "configuration"
    return None


def _role(kind: str, line: str) -> str:
    if kind != "source":
        return kind
    if BRANCH.search(line):
        return "branch"
    if DECL.search(line):
        return "declaration"
    if STATE.search(line):
        return "state"
    if CALL.search(line):
        return "call"
    return "body"


def _rank(candidate: dict[str, Any]) -> tuple:
    return (-candidate["score"], candidate["path"], candidate["start_line"])


def _discover(snapshot: Path, facets: list[dict[str, Any]], budget: int) -> dict[str, Any]:
    # The snapshot is private; do not read the live checkout or follow links.
    deadline = monotonic() + 6
    counts: Counter = Counter()
    languages: Counter = Counter()
    best: dict[int, list[dict[str, Any]]] = {f["id"]: [] for f in facets}
    examined = read_bytes = 0
    limit = None
    for directory, dirs, names in os.walk(snapshot, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink()
                         and not d.startswith(".") and not SECRET.search(d)
                         and d not in {"node_modules", "vendor", "dist", "build", "__pycache__"})
        for name in sorted(names):
            if examined >= MAX_PATHS or monotonic() >= deadline:
                limit = "path-limit" if examined >= MAX_PATHS else "time-limit"
                break
            examined += 1
            path = Path(directory) / name
            rel = path.relative_to(snapshot)
            kind = _file_kind(rel)
            if kind is None or path.is_symlink() or not path.is_file():
                counts["excluded"] += 1
                continue
            try:
                size = path.stat().st_size
                if size > MAX_FILE_BYTES:
                    counts["oversized"] += 1
                    continue
                if read_bytes + size > MAX_BYTES:
                    limit = "byte-limit"
                    break
                data = path.read_bytes()
                read_bytes += len(data)
                if b"\x00" in data:
                    counts["binary"] += 1
                    continue
                lines = data.decode("utf-8").splitlines()
            except (OSError, UnicodeError):
                counts["unreadable"] += 1
                continue
            counts["read"] += 1
            if rel.suffix.lower() in SOURCE:
                languages[SOURCE[rel.suffix.lower()]] += 1
            digest = hashlib.sha256(data).hexdigest()
            path_terms = _terms(rel.as_posix())
            for offset in range(0, len(lines), WINDOW):
                if monotonic() >= deadline:
                    limit = "time-limit"
                    break
                window = lines[offset:offset + WINDOW]
                words = _terms(" ".join(window))
                for facet in facets:
                    matched = facet["terms"] & words
                    if not matched:
                        continue
                    roles = {_role(kind, line) for line in window if _terms(line) & matched}
                    role = min(roles, key=lambda r: (-PREFER[facet["need"]].get(r, 0), r))
                    score = 3 * len(matched) + len(facet["terms"] & path_terms) + PREFER[facet["need"]].get(role, 0)
                    score += 4 * sum(1 for c in facet["concepts"] if c <= words)        # the parts of a hyphenated concept found together
                    if facet["contrast"]:
                        score = max(1, score // 3)                                       # what the question says it is not about ranks lower
                    item = {"path": rel.as_posix(), "start_line": offset + 1,
                            "end_line": offset + len(window), "file_sha256": digest,
                            "kind": role, "score": score, "matched_term_count": len(matched),
                            "status": "candidate-not-validated"}
                    pool = best[facet["id"]]
                    pool.append(item)
                    pool.sort(key=_rank)
                    del pool[budget:]
            if limit:
                break
        if limit:
            break
    # Round-robin open facets; reuse a selected region rather than spending
    # another slot on it. No claims of semantic equivalence or validation.
    selected: dict[tuple, dict[str, Any]] = {}
    coverage = []
    for facet in facets:
        coverage.append({"id": facet["id"], "question": facet["question"], "need": facet["need"],
                         "status": "unresolved", "candidate_regions": []})
    for rank in range(budget):
        for facet, row in zip(facets, coverage):
            pool = best[facet["id"]]
            if rank >= len(pool):
                continue
            item = pool[rank]
            key = (item["path"], item["start_line"], item["end_line"])
            if key not in selected:
                if len(selected) >= budget:
                    continue
                selected[key] = {**item, "id": len(selected) + 1, "facet_ids": []}
            region = selected[key]
            region["facet_ids"].append(facet["id"])
            row["candidate_regions"].append(region["id"])
            row["status"] = "candidate-located-not-validated"
    return {"orientation": {"source_files_read_by_language": dict(sorted(languages.items())),
                            "paths_examined": examined, "bytes_read": read_bytes,
                            "file_counts": dict(sorted(counts.items())), "stopped_by": limit},
            "coverage": coverage, "regions": list(selected.values()),
            "region_budget": budget, "conclusion": "not-established",
            "limitations": [
                "Heuristic lexical evidence discovery, not a parser or a call graph. Declarations, calls and branches are candidate classifications.",
                "A located region does not establish an answer, correctness, reachability or a defect. No runtime observation was made.",
                "Coverage is restricted to admitted text, bounded paths, bytes, time and returned regions. No candidate does not mean no relevant code exists.",
                "Name-based exclusions are not secret detection. Reports contain questions and paths, not source excerpts; review before sharing.",
            ]}


def investigate(root: str | Path, question: str, *, commit: str | None = None, max_regions: int = 6) -> dict[str, Any]:
    """Return local candidate evidence and unresolved facets; no LLM or tools."""
    if not isinstance(question, str) or not 1 <= len(question) <= 2000:
        raise ScanError("question must contain 1–2000 characters")
    if type(max_regions) is not int or not 1 <= max_regions <= 20:
        raise ScanError("max_regions must be between 1 and 20")
    facets = _facets(question)
    with materialise(root, commit=commit) as (snapshot, source):
        result = _discover(snapshot, facets, max_regions)
    return {"schema": SCHEMA, "tool": {"name": "berea-community", "version": __version__},
            "source": source, **result}
