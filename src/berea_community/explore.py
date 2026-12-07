# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Bounded, model-free exploration with run-scoped working memory.

Starting from a question, read up to ``max_actions`` regions of an admitted snapshot, one at a time, choosing each by the
evidence it can add: what the open question facets need (a configured value, an enforcement point, stated intent, expected
behaviour, state handling) matched against what a region offers (declaration, branch, state handling, test, document), and by
links found in code already read (a declared value to the code that consumes it, a called function to its definition).
Nothing is read twice. Every read is a lead, not a finding: no region establishes an answer, and no model, network or
third-party tool is involved. Reports hold paths, line ranges and hashes, never source excerpts.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
from collections import Counter
from pathlib import Path
from time import monotonic
from typing import Any

from . import __version__
from .investigate import (BRANCH, MAX_BYTES, MAX_FILE_BYTES, MAX_PATHS, NEEDS, SECRET, SOURCE, STATE, _facets, _file_kind, _terms)
from .scan import ScanError, materialise

SCHEMA = "berea-community.exploration.v1"
WINDOW = 40
COVERED = 0.6      # a region this much already read is not read again
VALUE_DECL = re.compile(r"^\s*(?:(?:public|private|internal|fileprivate|static|final|let|var|const|val|readonly|export|default|override)\s+)*[A-Za-z_]\w*\s*"
                        r"(?::\s*[\w<>\[\]?.,]+)?\s*=\s*(?:[-+]?\d|[\"'\[{]|true\b|false\b|nil\b|None\b|null\b)")
DECL = re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|internal|fileprivate|open|static|final|override|async|export|default|abstract|protected)\s+)*"
                  r"(func|class|struct|enum|protocol|extension|actor|def|function|interface|type|trait|fn)\s+([A-Za-z_]\w*)")
MEMBER = re.compile(r"^(?: {0,4}|\t)(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|internal|fileprivate|open|static|final|override|lazy|readonly|protected|export)\s+)*"
                    r"(let|var|val|const)\s+([A-Za-z_]\w*)")
PY_CONST = re.compile(r"^([A-Z][A-Z0-9_]{2,})\s*(?::[^=]+)?=")
CALLED = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_]\w{3,})\s*\(")
GATEISH = re.compile(r"^(can|is|has|should|allow|check|consume|validate|authori[sz]e|verify|require|ensure|permit|may)[A-Z_]")
KEYWORDS = frozenset("if for while switch return guard else catch func def class struct enum print init self super with lambda assert raise throw".split())
NEED_KEY = {"intent": "INTENT", "expected": "EXPECTED", "enforcement": "ENFORCEMENT", "state": "STATE", "value": "VALUE", "general": "NEUTRAL"}
AFFINITY = {   # how well each kind of region answers each kind of need, 0..1
    "VALUE": {"declaration": 1.0, "document": 0.45, "test": 0.5, "branch": 0.3, "state": 0.2, "body": 0.35},
    "ENFORCEMENT": {"branch": 1.0, "test": 0.5, "document": 0.3, "declaration": 0.25, "state": 0.3, "body": 0.5},
    "INTENT": {"document": 1.0, "test": 0.6, "declaration": 0.3, "branch": 0.3, "state": 0.2, "body": 0.3},
    "EXPECTED": {"test": 1.0, "document": 0.5, "declaration": 0.25, "branch": 0.3, "state": 0.2, "body": 0.3},
    "STATE": {"state": 1.0, "branch": 0.7, "declaration": 0.5, "test": 0.4, "document": 0.4, "body": 0.35},
    "NEUTRAL": {"body": 1.0, "declaration": 0.7, "branch": 0.8, "state": 0.7, "test": 0.6, "document": 0.6},
}
COMMENT = ("#", "//", "*", "/*", "--")


def _tokens(name: str) -> set[str]:
    return {t for t in re.findall(r"[a-z][a-z0-9]*", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name).lower()) if len(t) >= 2}


def _stem(term: str) -> str:
    return term[:-1] if len(term) > 3 and term.endswith("s") else term


def _related(name: str, terms: set[str]) -> bool:
    return bool({_stem(t) for t in _tokens(name)} & {_stem(t) for t in terms})


def _declarations(lines: list[str]):
    """(index, kind, name) for every declaration. A let/var/val inside a function body is a local, not a configured value."""
    func_indent = None
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if func_indent is not None and (indent < func_indent or (indent == func_indent and not line.lstrip().startswith(("}", ")", "]")) or line.strip() == "}")):
            func_indent = None
        m = DECL.match(line)
        if m:
            if m.group(1) in ("func", "def", "fn", "function"):
                func_indent = indent
            yield i, m.group(1), m.group(2)
            continue
        m = MEMBER.match(line)
        if m and func_indent is None:
            yield i, m.group(1), m.group(2)
            continue
        m = PY_CONST.match(line)
        if m:
            yield i, "const", m.group(1)


# ------------------------------------------------------------------------------------------------ admitted corpus
def _load(snapshot: Path) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Bounded read of admitted text files. The snapshot is private to this run; links and hidden or secret-named paths are never followed."""
    deadline, files = monotonic() + 8, {}
    examined = read_bytes = 0
    limit = None
    for directory, dirs, names in os.walk(snapshot, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink() and not d.startswith(".") and not SECRET.search(d)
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
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                if read_bytes + path.stat().st_size > MAX_BYTES:
                    limit = "byte-limit"
                    break
                data = path.read_bytes()
                read_bytes += len(data)
                if b"\x00" in data:
                    continue
                lines = data.decode("utf-8").splitlines()
            except (OSError, UnicodeError):
                continue
            files[rel.as_posix()] = {"kind": kind, "lines": lines, "lower": [x.lower() for x in lines], "sha": hashlib.sha256(data).hexdigest()}
        if limit:
            break
    return files, {"paths_examined": examined, "bytes_read": read_bytes, "files_admitted": len(files), "stopped_by": limit}


# ------------------------------------------------------------------------------------------------ evidence valuation
def _profile(kind: str, lines: list[str]) -> dict[str, float]:
    """What kind of evidence a region offers, each 0..1, from its path kind and structure alone."""
    prof = dict.fromkeys(AFFINITY["VALUE"], 0.0)
    if kind == "document":
        prof["document"] = 1.0
        return prof
    code = [x for x in lines if x.strip() and not x.lstrip().startswith(COMMENT)]
    n = max(1, len(code))
    prof["declaration"] = 0.6 if kind == "configuration" else min(1.0, sum(1 for x in code if VALUE_DECL.match(x)) / (n * 0.1))
    prof["branch"] = min(1.0, sum(1 for x in code if BRANCH.search(x)) / (n * 0.08))
    prof["state"] = min(1.0, sum(1 for x in code if STATE.search(x)) / (n * 0.04))
    prof["test"] = 1.0 if kind == "test" else 0.0
    prof["body"] = 0.0 if kind in ("test", "configuration") else 1.0
    return prof


def _mix(facets: list[dict[str, Any]]) -> dict[str, float]:
    mix: dict[str, float] = {}
    for f in facets:
        if not f["contrast"]:
            mix[NEED_KEY[f["need"]]] = mix.get(NEED_KEY[f["need"]], 0.0) + 1.0
    if len(mix) > 1:
        mix.pop("NEUTRAL", None)
    return mix or {"NEUTRAL": 1.0}


def _factor(mix: dict[str, float], prof: dict[str, float]) -> tuple[float, str]:
    total = sum(mix.values()) or 1.0
    got, top, kind = 0.0, max(mix, key=lambda n: (mix[n], n)), "body"
    for need, w in mix.items():
        value, k = max((AFFINITY[need][k] * prof[k], k) for k in AFFINITY[need])
        got += (w / total) * value
        if need == top:
            kind = k
    return 0.3 + 1.7 * got, kind


def _fraction(intervals: list[tuple[int, int]], a: int, b: int) -> float:
    covered = sum(max(0, min(b, hi) - max(a, lo) + 1) for lo, hi in intervals)
    return min(1.0, covered / max(1, b - a + 1))


# ------------------------------------------------------------------------------------------------ the exploration
class _Memory:
    """Run-scoped working memory: what was read (anchors only), the symbols those reads declared and used, and facet coverage."""

    def __init__(self, facets: list[dict[str, Any]]):
        self.read: dict[str, list[tuple[int, int]]] = {}
        self.declared: dict[str, str] = {}          # name -> defining path
        self.used: set[str] = set()
        self.avoided = 0
        self.state = {f["id"]: "unresolved" for f in facets}

    def seen(self, path: str, a: int, b: int) -> float:
        return _fraction(self.read.get(path, []), a, b)

    def absorb(self, files, facets, path: str, a: int, b: int) -> None:
        self.read.setdefault(path, []).append((a, b))
        entry = files[path]
        region = entry["lines"][a - 1:b]
        words = _terms(" ".join(region))
        if entry["kind"] != "document":
            for _, _, name in _declarations(region):
                self.declared.setdefault(name, path)
            self.used.update(n for n in CALLED.findall("\n".join(region)) if n not in KEYWORDS)
        for f in facets:
            if f["terms"] & words and self.state[f["id"]] == "unresolved":
                self.state[f["id"]] = "underway"
            if entry["kind"] != "document" and any(len(f["terms"]) and sum(_stem(t) in {_stem(x) for x in _tokens(n)} for t in f["terms"]) / len(f["terms"]) >= 0.5
                                                    for _, _, n in _declarations(region)):
                self.state[f["id"]] = "declaration-read"


def _facet_candidates(files, facets, mem: _Memory, idf, mix, deadline):
    out = []
    for f in facets:
        if mem.state[f["id"]] == "declaration-read":
            continue
        terms = sorted((t for t in f["terms"] if t in idf), key=lambda t: (-idf[t], t))[:6]
        if not terms:
            continue
        norm = sum(idf[t] for t in terms) or 1.0
        best = None
        for path, entry in files.items():
            if monotonic() > deadline:
                break
            lower = entry["lower"]
            hits = sorted({i for t in terms for i, x in enumerate(lower, 1) if t in x})
            for centre in hits[:40]:
                a = max(1, centre - 3)
                b = min(len(lower), a + WINDOW - 1)
                matched = {t for t in terms if any(t in x for x in lower[a - 1:b])}
                gain = 3.0 * sum(idf[t] for t in matched) / norm
                gain += 4.0 * sum(1 for c in f["concepts"] if all(any(_stem(w) in x for x in lower[a - 1:b]) for w in c))
                factor, kind = _factor(_mix([f]) if not f["contrast"] else mix, _profile(entry["kind"], entry["lines"][a - 1:b]))
                gain *= factor * (1.0 - mem.seen(path, a, b)) * (0.4 if f["contrast"] else 1.0)
                if best is None or gain > best["gain"]:
                    best = {"path": path, "start": a, "end": b, "gain": gain, "kind": kind, "why": "facet", "facets": [f["id"]], "need": NEED_KEY[f["need"]]}
        if best and best["gain"] > 0:
            out.append(best)
    return out


def _links(files, facets, mem: _Memory, mix):
    """Leads found in code already read: called functions to their definitions, declared values to the code that consumes them."""
    out, terms = [], {t for f in facets for t in f["terms"]}
    defs: dict[str, tuple[str, int]] = {}
    for path, entry in files.items():
        if entry["kind"] != "document":
            for i, _, name in _declarations(entry["lines"]):
                defs.setdefault(name, (path, i + 1))
    window = lambda path, line: (max(1, line - 3), min(len(files[path]["lines"]), max(1, line - 3) + WINDOW - 1))
    for name in sorted(mem.used):
        if name in mem.declared or name not in defs or not _related(name, terms):
            continue
        path, line = defs[name]
        a, b = window(path, line)
        seen = mem.seen(path, a, b)
        if seen >= COVERED:
            continue
        factor, kind = _factor(mix, _profile(files[path]["kind"], files[path]["lines"][a - 1:b]))
        out.append({"path": path, "start": a, "end": b, "gain": 4.0 * (1 - seen) * factor, "kind": kind, "why": "dependency", "facets": [], "need": None,
                    "via": name})
    clusters: dict[tuple[str, int], list[tuple[str, int]]] = {}
    for name, defpath in sorted(mem.declared.items()):
        if len(name) < 4 or not (_related(name, terms) or any(NEED_KEY[f["need"]] == "ENFORCEMENT" for f in facets) and GATEISH.match(name)):
            continue
        pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])")
        users = []
        for path, entry in files.items():
            if entry["kind"] == "document":
                continue
            unread = [i for i, x in enumerate(entry["lines"], 1) if pattern.search(x) and not DECL.match(x) and not MEMBER.match(x)
                      and not x.lstrip().startswith(("import", "from", "#include", "using"))
                      and not any(lo <= i <= hi for lo, hi in mem.read.get(path, []))]
            if unread:
                users.append((path, unread[0]))
        if 1 <= len(users) <= 4:
            for path, line in users[:2]:
                clusters.setdefault((path, line // 8), []).append((name, defpath, line))
    for (path, _), members in sorted(clusters.items()):
        first = min(m[2] for m in members)
        lines = files[path]["lines"]
        head = next((ln for ln in range(first, max(0, first - 14), -1) if DECL.match(lines[ln - 1])), None)
        a = head or max(1, first - 3)
        b = min(len(lines), a + WINDOW - 1)
        if b - a + 1 < 20:
            a = max(1, b - WINDOW + 1)
        seen = mem.seen(path, a, b)
        if seen >= COVERED:
            continue
        names = sorted({m[0] for m in members if a <= m[2] <= b})
        factor, kind = _factor(mix, _profile(files[path]["kind"], lines[a - 1:b]))
        cross = any(m[1] != path for m in members)
        gain = (1 - seen) * (3.4 + 0.2 * len([n for n in names if _related(n, terms)]) + (0.3 * min(len(names), 8) if len(names) >= 3 else 0.0) + (0.6 if cross else 0.0)) * factor
        out.append({"path": path, "start": a, "end": b, "gain": gain, "kind": kind, "why": "consumer", "facets": [], "need": None, "via": names[0] if names else members[0][0]})
    return out


def explore(root: str | Path, question: str, *, commit: str | None = None, max_actions: int = 6) -> dict[str, Any]:
    """Return an exploration trail and per-facet coverage for ``question``; no LLM, network or third-party tool."""
    if not isinstance(question, str) or not 1 <= len(question) <= 2000:
        raise ScanError("question must contain 1–2000 characters")
    if type(max_actions) is not int or not 1 <= max_actions <= 12:
        raise ScanError("max_actions must be between 1 and 12")
    facets = _facets(question)
    with materialise(root, commit=commit) as (snapshot, source):
        files, orientation = _load(snapshot)
    n = max(1, len(files))
    all_terms = {t for f in facets for t in f["terms"]}
    df = {t: sum(1 for e in files.values() if any(t in x for x in e["lower"])) for t in all_terms}
    idf = {t: math.log(1 + n / max(1, df[t])) for t in all_terms if df[t]}
    mix = _mix(facets)
    mem, trail = _Memory(facets), []
    deadline = monotonic() + 10
    for step in range(1, max_actions + 1):
        candidates = _facet_candidates(files, facets, mem, idf, mix, deadline) + _links(files, facets, mem, mix)
        candidates = [c for c in candidates if mem.seen(c["path"], c["start"], c["end"]) < COVERED]
        mem.avoided += 0
        if not candidates:
            break
        best = min(candidates, key=lambda c: (-c["gain"] / (1 + (c["end"] - c["start"]) * 15 / 4 / 2000), c["path"], c["start"]))
        entry = files[best["path"]]
        before = dict(mem.state)
        mem.absorb(files, facets, best["path"], best["start"], best["end"])
        trail.append({"action": step, "path": best["path"], "start_line": best["start"], "end_line": best["end"], "file_sha256": entry["sha"],
                      "chosen_because": best["why"], "region_kind": best["kind"], "need": best["need"], "via": best.get("via"),
                      "facet_ids": best["facets"], "advanced": [i for i, s in mem.state.items() if s != before[i]]})
    unique = sum(sum(hi - lo + 1 for lo, hi in _merge(v)) for v in mem.read.values())
    return {"schema": SCHEMA, "tool": {"name": "berea-community", "version": __version__}, "source": source,
            "orientation": {**orientation, "languages": dict(sorted(Counter(SOURCE[Path(p).suffix.lower()] for p, e in files.items() if e["kind"] in ("source", "test")
                                                                           and Path(p).suffix.lower() in SOURCE).items()))},
            "trail": trail,
            "coverage": [{"id": f["id"], "question": f["question"], "need": f["need"], "contrast": f["contrast"], "status": mem.state[f["id"]]} for f in facets],
            "metrics": {"actions": len(trail), "action_budget": max_actions, "unique_lines_read": unique, "rereads": 0},
            "conclusion": "not-established",
            "limitations": [
                "Heuristic lexical and structural exploration, not a parser or call graph. Declarations, calls, consumers and branches are candidate classifications.",
                "A region read here is a lead. It does not establish an answer, correctness, reachability or a defect; 'declaration-read' means a read region declares a name "
                "matching the facet, nothing more. No runtime observation was made and nothing was validated.",
                "Coverage is restricted to admitted text files, bounded paths, bytes, time and the action budget; unread code may be decisive.",
                "Reports hold paths, line ranges and hashes, not source excerpts. Name-based exclusions are not secret detection; review before sharing.",
            ]}


def _merge(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return [(a, b) for a, b in out]
