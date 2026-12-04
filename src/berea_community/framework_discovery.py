# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .system_graph import GraphEdge, GraphNode, SystemGraph


_HTTP_METHODS = {"get","post","put","patch","delete","options","head"}


def discover_framework_surfaces(
    root: str | Path,
    *,
    repository: str,
    version: str = "framework-discovered",
) -> SystemGraph:
    root_path = Path(root).resolve()
    nodes: dict[str, GraphNode] = {}
    edges: dict[tuple[str,str,str], GraphEdge] = {}

    _discover_python_routes(root_path, nodes, edges)
    _discover_next_routes(root_path, nodes, edges)
    _discover_sql(root_path, nodes, edges)
    _discover_env_and_secrets(root_path, nodes, edges)

    return SystemGraph(
        repository=repository,
        version=version,
        nodes=tuple(nodes[k] for k in sorted(nodes)),
        edges=tuple(edges[k] for k in sorted(edges)),
    )


def _discover_python_routes(root: Path, nodes: dict[str, GraphNode], edges: dict[tuple[str,str,str], GraphEdge]) -> None:
    for path in sorted(root.rglob("*.py")):
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue

        module_id = f"component:file:{path.relative_to(root)}"
        nodes.setdefault(
            module_id,
            GraphNode(
                node_id=module_id,
                kind="component",
                label=str(path.relative_to(root)),
                attributes={"source_path": str(path.relative_to(root)), "discovered": True},
            ),
        )

        for item in ast.walk(tree):
            if not isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for dec in item.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    method = dec.func.attr.lower()
                    if method not in _HTTP_METHODS:
                        continue
                    route = _literal_string(dec.args[0]) if dec.args else None
                    if not route:
                        continue
                    route_id = f"route:{method.upper()}:{route}"
                    nodes[route_id] = GraphNode(
                        node_id=route_id,
                        kind="route",
                        label=f"{method.upper()} {route}",
                        attributes={
                            "framework": "python-decorator",
                            "source_path": str(path.relative_to(root)),
                            "handler": item.name,
                            "discovered": True,
                        },
                    )
                    key=(route_id,module_id,"implements")
                    edges[key]=GraphEdge(source=route_id,target=module_id,kind="implements",attributes={"source":"python-ast"})


def _discover_next_routes(root: Path, nodes: dict[str, GraphNode], edges: dict[tuple[str,str,str], GraphEdge]) -> None:
    patterns = ("route.ts","route.tsx","route.js","route.jsx")
    for pattern in patterns:
        for path in sorted(root.rglob(pattern)):
            rel=path.relative_to(root)
            parts=list(rel.parts)
            route_path="/"
            try:
                app_index=parts.index("app")
                route_parts=parts[app_index+1:-1]
                route_path="/" + "/".join(route_parts)
            except ValueError:
                continue
            text=path.read_text(encoding="utf-8",errors="replace")
            for method in sorted(_HTTP_METHODS):
                if re.search(rf"export\s+(?:async\s+)?function\s+{method.upper()}\b", text) or re.search(rf"export\s+const\s+{method.upper()}\b", text):
                    route_id=f"route:{method.upper()}:{route_path}"
                    component_id=f"component:file:{rel}"
                    nodes[component_id]=GraphNode(node_id=component_id,kind="component",label=str(rel),attributes={"source_path":str(rel),"discovered":True})
                    nodes[route_id]=GraphNode(node_id=route_id,kind="route",label=f"{method.upper()} {route_path}",attributes={"framework":"nextjs-app-router","source_path":str(rel),"discovered":True})
                    edges[(route_id,component_id,"implements")]=GraphEdge(source=route_id,target=component_id,kind="implements",attributes={"source":"filesystem+export"})


def _discover_sql(root: Path, nodes: dict[str, GraphNode], edges: dict[tuple[str,str,str], GraphEdge]) -> None:
    table_re=re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)",re.I)
    policy_re=re.compile(r"create\s+policy\s+[\'\"]?([^\'\"\n]+?)[\'\"]?\s+on\s+([\w.\"]+)",re.I)
    table_ref_re=re.compile(r"\b(?:from|join|update|into|delete\s+from)\s+([\w.\"]+)",re.I)
    for path in sorted(root.rglob("*.sql")):
        rel=str(path.relative_to(root))
        text=path.read_text(encoding="utf-8",errors="replace")
        component_id=f"component:file:{rel}"
        nodes[component_id]=GraphNode(
            node_id=component_id,
            kind="component",
            label=rel,
            attributes={"source_path":rel,"discovered":True},
        )
        for match in table_re.finditer(text):
            raw=match.group(1).replace('"',"")
            node_id=f"data:table:{raw}"
            nodes[node_id]=GraphNode(node_id=node_id,kind="data_store",label=raw,attributes={"source_path":rel,"database_object":"table","discovered":True})
            edges[(component_id,node_id,"writes")]=GraphEdge(
                source=component_id,target=node_id,kind="writes",attributes={"source":"sql-ddl"}
            )
        for match in policy_re.finditer(text):
            name=match.group(1).strip()
            table=match.group(2).replace('"',"")
            node_id=f"boundary:rls-policy:{name}"
            nodes[node_id]=GraphNode(node_id=node_id,kind="trust_boundary",label=f"RLS policy: {name}",attributes={"source_path":rel,"table":table,"discovered":True})
            table_id=f"data:table:{table}"
            if table_id not in nodes:
                nodes[table_id]=GraphNode(node_id=table_id,kind="data_store",label=table,attributes={"source_path":rel,"database_object":"table-reference","discovered":True})
            edges[(node_id,table_id,"required_by")]=GraphEdge(
                source=node_id,target=table_id,kind="required_by",attributes={"source":"sql-policy-on-table"}
            )
        for match in table_ref_re.finditer(text):
            table=match.group(1).replace('"',"")
            table_id=f"data:table:{table}"
            if table_id not in nodes:
                nodes[table_id]=GraphNode(node_id=table_id,kind="data_store",label=table,attributes={"source_path":rel,"database_object":"table-reference","discovered":True})
            edges[(component_id,table_id,"uses")]=GraphEdge(
                source=component_id,target=table_id,kind="uses",attributes={"source":"sql-reference"}
            )

def _discover_env_and_secrets(root: Path, nodes: dict[str, GraphNode], edges: dict[tuple[str,str,str], GraphEdge]) -> None:
    env_re=re.compile(r"(?:process\.env\.|os\.environ\[|os\.getenv\(|Environment\.GetEnvironmentVariable\()[\"']?([A-Z][A-Z0-9_]{2,})")
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".py",".ts",".tsx",".js",".jsx",".swift",".kt",".kts",".cs"}:
            continue
        try:
            text=path.read_text(encoding="utf-8",errors="replace")
        except OSError:
            continue
        rel=str(path.relative_to(root))
        for match in env_re.finditer(text):
            name=match.group(1)
            dep_id=f"dependency:env:{name}"
            nodes[dep_id]=GraphNode(node_id=dep_id,kind="external_dependency",label=name,attributes={"source_path":rel,"kind":"environment-variable","discovered":True})


def _literal_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value,str):
        return node.value
    return None


def infer_framework_relationships(graph: SystemGraph) -> SystemGraph:
    nodes = graph.node_map()
    edges = list(graph.edges)
    keys = {(e.source, e.target, e.kind) for e in edges}

    components_by_path: dict[str, str] = {}
    for node in graph.nodes:
        path = node.attributes.get("source_path")
        if path and node.kind == "component":
            components_by_path[str(path)] = node.node_id

    boundaries_by_path: dict[str, list[str]] = {}
    stores_by_path: dict[str, list[str]] = {}
    dependencies_by_path: dict[str, list[str]] = {}

    for node in graph.nodes:
        path = node.attributes.get("source_path")
        if not path:
            continue
        path = str(path)
        if node.kind == "trust_boundary":
            boundaries_by_path.setdefault(path, []).append(node.node_id)
        elif node.kind == "data_store":
            stores_by_path.setdefault(path, []).append(node.node_id)
        elif node.kind == "external_dependency":
            dependencies_by_path.setdefault(path, []).append(node.node_id)

    for node in graph.nodes:
        if node.kind != "route":
            continue
        path = str(node.attributes.get("source_path") or "")
        component = components_by_path.get(path)
        if component:
            key = (node.node_id, component, "implements")
            if key not in keys:
                edges.append(GraphEdge(source=node.node_id,target=component,kind="implements",attributes={"source":"source-path-correlation"}))
                keys.add(key)
            for boundary in boundaries_by_path.get(path, []):
                key = (node.node_id, boundary, "crosses")
                if key not in keys:
                    edges.append(GraphEdge(source=node.node_id,target=boundary,kind="crosses",attributes={"source":"source-path-correlation","strength":"indicator"}))
                    keys.add(key)
            for store in stores_by_path.get(path, []):
                key = (node.node_id, store, "uses")
                if key not in keys:
                    edges.append(GraphEdge(source=node.node_id,target=store,kind="uses",attributes={"source":"source-path-correlation","strength":"indicator"}))
                    keys.add(key)
            for dep in dependencies_by_path.get(path, []):
                key = (node.node_id, dep, "depends_on")
                if key not in keys:
                    edges.append(GraphEdge(source=node.node_id,target=dep,kind="depends_on",attributes={"source":"source-path-correlation","strength":"indicator"}))
                    keys.add(key)

    return SystemGraph(
        repository=graph.repository,
        version=graph.version,
        nodes=graph.nodes,
        edges=tuple(edges),
    )
