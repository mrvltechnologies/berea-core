# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
from __future__ import annotations

import re
from pathlib import Path

from .system_graph import GraphEdge, GraphNode, SystemGraph


_SOURCE_SUFFIXES = {".ts",".tsx",".js",".jsx",".swift",".kt",".kts",".java",".cs"}

_IMPORT_PATTERNS = {
    ".ts": [
        re.compile(r"import\s+(?:[^'\"]+\s+from\s+)?['\"]([^'\"]+)['\"]"),
        re.compile(r"require\(['\"]([^'\"]+)['\"]\)"),
    ],
    ".tsx": [
        re.compile(r"import\s+(?:[^'\"]+\s+from\s+)?['\"]([^'\"]+)['\"]"),
        re.compile(r"require\(['\"]([^'\"]+)['\"]\)"),
    ],
    ".js": [
        re.compile(r"import\s+(?:[^'\"]+\s+from\s+)?['\"]([^'\"]+)['\"]"),
        re.compile(r"require\(['\"]([^'\"]+)['\"]\)"),
    ],
    ".jsx": [
        re.compile(r"import\s+(?:[^'\"]+\s+from\s+)?['\"]([^'\"]+)['\"]"),
        re.compile(r"require\(['\"]([^'\"]+)['\"]\)"),
    ],
    ".swift": [
        re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_]*)", re.M),
    ],
    ".kt": [
        re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.*]+)", re.M),
    ],
    ".kts": [
        re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.*]+)", re.M),
    ],
    ".java": [
        re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.*]+);", re.M),
    ],
    ".cs": [
        re.compile(r"^\s*using\s+([A-Za-z_][A-Za-z0-9_.]+);", re.M),
    ],
}


def discover_language_dependencies(
    root: str | Path,
    *,
    repository: str,
    version: str = "language-discovered",
) -> SystemGraph:
    root_path=Path(root).resolve()
    nodes: dict[str,GraphNode]={}
    edges: dict[tuple[str,str,str],GraphEdge]={}

    files=[p for p in sorted(root_path.rglob("*")) if p.is_file() and p.suffix.lower() in _SOURCE_SUFFIXES]
    path_to_node: dict[str,str]={}

    for path in files:
        rel=str(path.relative_to(root_path))
        node_id=f"component:file:{rel}"
        path_to_node[rel]=node_id
        nodes[node_id]=GraphNode(
            node_id=node_id,
            kind="component",
            label=rel,
            attributes={
                "source_path":rel,
                "language":_language_for(path.suffix.lower()),
                "discovered":True,
            },
        )

    for path in files:
        rel=str(path.relative_to(root_path))
        source=path_to_node[rel]
        text=path.read_text(encoding="utf-8",errors="replace")
        suffix=path.suffix.lower()
        for pattern in _IMPORT_PATTERNS.get(suffix,()):
            for match in pattern.finditer(text):
                dependency=match.group(1)
                target=_resolve_dependency(path,dependency,root_path,path_to_node)
                if target:
                    edges[(source,target,"depends_on")]=GraphEdge(
                        source=source,
                        target=target,
                        kind="depends_on",
                        attributes={"source":"language-import","raw_dependency":dependency},
                    )
                else:
                    dep_id=f"dependency:module:{dependency}"
                    nodes.setdefault(
                        dep_id,
                        GraphNode(
                            node_id=dep_id,
                            kind="external_dependency",
                            label=dependency,
                            attributes={"language":_language_for(suffix),"discovered":True},
                        ),
                    )
                    edges[(source,dep_id,"depends_on")]=GraphEdge(
                        source=source,
                        target=dep_id,
                        kind="depends_on",
                        attributes={"source":"language-import","raw_dependency":dependency},
                    )

    return SystemGraph(
        repository=repository,
        version=version,
        nodes=tuple(nodes[k] for k in sorted(nodes)),
        edges=tuple(edges[k] for k in sorted(edges)),
    )


def _language_for(suffix:str)->str:
    return {
        ".ts":"typescript",".tsx":"typescript",".js":"javascript",".jsx":"javascript",
        ".swift":"swift",".kt":"kotlin",".kts":"kotlin",".java":"java",".cs":"csharp",
    }.get(suffix,suffix.lstrip("."))


def _resolve_dependency(path:Path, dependency:str, root:Path, path_to_node:dict[str,str])->str|None:
    if path.suffix.lower() in {".ts",".tsx",".js",".jsx"} and dependency.startswith("."):
        base=(path.parent/dependency).resolve()
        candidates=[]
        for suffix in (".ts",".tsx",".js",".jsx"):
            candidates.append(base.with_suffix(suffix))
        for suffix in (".ts",".tsx",".js",".jsx"):
            candidates.append(base / f"index{suffix}")
        for candidate in candidates:
            try:
                rel=str(candidate.relative_to(root))
            except ValueError:
                continue
            if rel in path_to_node:
                return path_to_node[rel]
    return None
