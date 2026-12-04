# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


NODE_KINDS = {
    "actor",
    "component",
    "route",
    "data_store",
    "trust_boundary",
    "capability",
    "claim",
    "external_dependency",
    "entrypoint",
}

EDGE_KINDS = {
    "uses",
    "calls",
    "reads",
    "writes",
    "crosses",
    "implements",
    "depends_on",
    "exposes",
    "contains",
    "proved_by",
    "required_by",
}


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    kind: str
    label: str
    attributes: dict[str, Any]

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "GraphNode":
        for key in ("node_id", "kind", "label"):
            if key not in value:
                raise ValueError(f"graph node missing {key}")
        kind = str(value["kind"])
        if kind not in NODE_KINDS:
            raise ValueError(f"unsupported graph node kind: {kind}")
        return cls(
            node_id=str(value["node_id"]),
            kind=kind,
            label=str(value["label"]),
            attributes=dict(value.get("attributes", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "kind": self.kind,
            "label": self.label,
            "attributes": self.attributes,
        }


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    kind: str
    attributes: dict[str, Any]

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "GraphEdge":
        for key in ("source", "target", "kind"):
            if key not in value:
                raise ValueError(f"graph edge missing {key}")
        kind = str(value["kind"])
        if kind not in EDGE_KINDS:
            raise ValueError(f"unsupported graph edge kind: {kind}")
        return cls(
            source=str(value["source"]),
            target=str(value["target"]),
            kind=kind,
            attributes=dict(value.get("attributes", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "kind": self.kind,
            "attributes": self.attributes,
        }


@dataclass(frozen=True)
class SystemGraph:
    repository: str
    version: str
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "SystemGraph":
        for key in ("repository", "version", "nodes", "edges"):
            if key not in value:
                raise ValueError(f"system graph missing {key}")
        nodes = tuple(GraphNode.from_dict(x) for x in value["nodes"])
        edges = tuple(GraphEdge.from_dict(x) for x in value["edges"])
        node_ids = [x.node_id for x in nodes]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("system graph contains duplicate node_id values")
        known = set(node_ids)
        for edge in edges:
            if edge.source not in known or edge.target not in known:
                raise ValueError(f"edge references unknown node: {edge.source}->{edge.target}")
        return cls(
            repository=str(value["repository"]),
            version=str(value["version"]),
            nodes=nodes,
            edges=edges,
        )

    @classmethod
    def load(cls, path: str | Path) -> "SystemGraph":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository": self.repository,
            "version": self.version,
            "nodes": [x.to_dict() for x in self.nodes],
            "edges": [x.to_dict() for x in self.edges],
        }

    def node_map(self) -> dict[str, GraphNode]:
        return {x.node_id: x for x in self.nodes}

    def neighbors(self, node_id: str, *, edge_kinds: Iterable[str] | None = None) -> list[str]:
        allowed = None if edge_kinds is None else set(edge_kinds)
        result: list[str] = []
        for edge in self.edges:
            if allowed is not None and edge.kind not in allowed:
                continue
            if edge.source == node_id:
                result.append(edge.target)
            elif edge.target == node_id:
                result.append(edge.source)
        return sorted(set(result))

    def nodes_by_kind(self, kind: str) -> list[GraphNode]:
        return [x for x in self.nodes if x.kind == kind]
