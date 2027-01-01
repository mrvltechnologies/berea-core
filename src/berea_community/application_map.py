# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""A bounded static projection of public source and declared intent. No retained state."""

import re
import tempfile
from collections import defaultdict
from html import escape
from pathlib import Path

from . import intent_contract as contract
from .framework_discovery import discover_framework_surfaces
from .language_discovery import discover_language_dependencies
from .scan import materialise
from .sdk import digest

SCREEN = re.compile(r"\bstruct\s+(\w+)\s*:\s*(?:SwiftUI\.)?View\b")
FETCH = re.compile(r"""\bfetch\(\s*["'](/[A-Za-z0-9_./-]{1,160})["']\s*\)""")
ACTOR = re.compile(r"- ([A-Za-z][A-Za-z0-9 _-]{0,48}) -> (EI-[0-9]{1,9})")
LIMIT = 8192


def build(root, commit=None):
    with (
        materialise(
            root,
            commit=commit,
            max_file_bytes=512_000,
            max_total_bytes=64_000_000,
            max_files=16000,
        ) as (snapshot, source),
        tempfile.TemporaryDirectory() as tmp,
    ):
        # Only bounded, text-only admitted files reach discovery. Never run project imports.
        files = {}
        skipped = 0
        size = 0
        for path in sorted(
            snapshot.rglob("*"),
            key=lambda p: (
                p.relative_to(snapshot).as_posix()
                not in {contract.DOCUMENT, "docs/ACTORS.md"},
                p,
            ),
        ):
            rel = path.relative_to(snapshot).as_posix()
            if not path.is_file() or not (
                contract.role(rel) or rel == "docs/ACTORS.md"
            ):
                continue
            if (
                len(files) >= contract.MAX_FILES
                or path.stat().st_size > contract.MAX_FILE
            ):
                skipped += 1
                continue
            raw = path.read_bytes()
            if size + len(raw) > contract.MAX_BYTES or b"\0" in raw:
                skipped += 1
                continue
            try:
                text = raw.decode()
            except UnicodeError:
                skipped += 1
                continue
            size += len(raw)
            files[rel] = text
            target = Path(tmp) / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        graph = project(Path(tmp), files, source)
        graph["omitted_inputs"] = skipped + sum(
            e["reason"] != "version-control metadata not scanned"
            for e in source["skipped"]
        )
        return graph


def project(root, files, source):
    nodes = {}
    edges = set()
    routes = defaultdict(set)
    invalid = 0

    def node(kind, label):
        key = digest([kind, label])[:24]
        nodes[key] = dict(id=key, kind=kind, label=label)
        if len(nodes) > LIMIT:
            raise ValueError("map node limit")
        return key

    def link(a, b, relation, path, line=None):
        edges.add((a, b, relation, path, line or 0))
        if len(edges) > LIMIT * 2:
            raise ValueError("map edge limit")

    def file(rel):
        return node("test" if contract.role(rel) == "test" else "file", rel)

    for discover in (discover_framework_surfaces, discover_language_dependencies):
        g = discover(root, repository="local")
        index = {}
        for n in g.nodes:
            rel = n.attributes.get("source_path")
            if n.kind == "component":
                index[n.node_id] = file(rel)
                continue
            if n.attributes.get("kind") == "environment-variable":
                continue
            if (
                len(n.label) > 200
                or any(ord(c) < 32 for c in n.label)
                or (
                    n.kind in {"route", "external_dependency"}
                    and not re.fullmatch(r"[\w /@.{}:*-]+", n.label)
                )
            ):
                invalid += 1
                continue
            item = node(n.kind, n.label)
            index[n.node_id] = item
            if rel in files:
                link(file(rel), item, "references", rel)
            if n.kind == "route":
                routes[n.label].add(item)
        for e in g.edges:
            if e.source not in index or e.target not in index:
                continue
            a, b = index[e.source], index[e.target]
            origin = next(
                (
                    nodes[k]["label"]
                    for k in (a, b)
                    if nodes[k]["kind"] in {"file", "test"}
                ),
                None,
            )
            if origin:
                relation = {"writes": "declares", "implements": "handled_by"}.get(
                    e.kind, e.kind
                )
                link(a, b, relation, origin)
    intent = contract.analyze(files, source["commit"])
    decisions = {d["id"]: node("decision", d["id"]) for d in intent["decisions"]}
    for d in intent["decisions"]:
        key = decisions[d["id"]]
        link(
            file(contract.DOCUMENT),
            key,
            "documents",
            contract.DOCUMENT,
            d["declaration"]["line"],
        )
        for field, kind in (
            ("implementation", "implementation_reference"),
            ("tests", "test_reference"),
        ):
            for ref in d[field]:
                link(key, file(ref["path"]), kind, ref["path"], ref["line"])
        for dep in d["depends_on"]:
            link(
                key,
                decisions[dep],
                "depends_on",
                contract.DOCUMENT,
                d["declaration"]["line"],
            )
    for rel, text in files.items():
        path = Path(rel)
        if path.name in ("page.jsx", "page.tsx"):
            link(node("screen", rel), file(rel), "declared_in", rel)
        for i, line in enumerate(text.splitlines(), 1):
            if rel == "docs/ACTORS.md" and (m := ACTOR.fullmatch(line)):
                if m[2] in decisions:
                    link(node("actor", m[1]), decisions[m[2]], "declared_for", rel, i)
                else:
                    invalid += 1
            if path.suffix == ".swift" and (m := SCREEN.search(line)):
                link(node("screen", rel + "#" + m[1]), file(rel), "declared_in", rel, i)
            if path.suffix in {".js", ".jsx", ".ts", ".tsx"}:
                for match in FETCH.finditer(line):
                    targets = routes.get("GET " + match[1], set())
                    if not targets:
                        invalid += 1
                    for route in targets:
                        link(file(rel), route, "literal_fetch_candidate", rel, i)
    connected = {n for e in edges for n in e[:2]}
    return dict(
        schema="berea-community.static-map.v1",
        source=source,
        nodes=sorted(nodes.values(), key=lambda n: n["id"]),
        edges=[
            dict(source=a, target=b, relation=k, path=p, line=i or None)
            for a, b, k, p, i in sorted(edges)
        ],
        intent_flows=intent_flows(nodes, edges),
        isolated=sorted(set(nodes) - connected),
        unresolved_or_filtered=invalid,
        intent_issues=intent["issues"],
        files_admitted=len(files),
        behaviour="UNVERIFIED",
        release_authoritative=False,
        limitations=[
            "Syntactic candidates only. No runtime observations, actor inference or complete call graph.",
            "A reference does not establish access, coverage, execution or even reachability.",
        ],
    )


def intent_flows(nodes, edges):
    """One local reading guide per decision. No transitive guesses or path expansion."""
    groups = {
        key: defaultdict(set) for key, n in nodes.items() if n["kind"] == "decision"
    }
    fields = {
        "declared_for": "actors",
        "implementation_reference": "implementation",
        "test_reference": "tests",
        "depends_on": "dependencies",
    }
    for a, b, relation, _, _ in edges:
        if relation in fields:
            decision, ref = (b, a) if relation == "declared_for" else (a, b)
            if decision in groups:
                groups[decision][fields[relation]].add(ref)
    result = []
    for key, group in sorted(groups.items()):
        links = {field: sorted(group[field]) for field in fields.values()}
        missing = [
            field for field in ("actors", "implementation", "tests") if not links[field]
        ]
        result.append(dict(decision=key, **links, missing_references=missing))
    return result


def render(graph):
    """Standalone script-free, escaped, linked index. No remote assets."""
    parts = [
        """<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Berea Core · Static map</title><style>body{font:16px/1.55 system-ui;color:#103042;
max-width:65rem;margin:3rem auto;padding:1rem;background:#f4f8f9;overflow-wrap:anywhere}
article{background:white;border-left:4px solid #03958b;margin:1rem 0;padding:1rem}
article:target{background:#fff3cd}a{color:#075e68}small{color:#526579}h2{font-size:1.05rem;margin:0}</style>
<h1>Berea Core · Static map</h1><p>Source references only · Behaviour unverified</p>"""
    ]
    labels = {n["id"]: escape(n["label"]) for n in graph["nodes"]}
    parts.append(
        f"<p>{graph['source']['commit'] or 'Working tree'} · {len(labels)} nodes · {len(graph['edges'])} links · {graph['omitted_inputs']} omitted inputs · {graph['unresolved_or_filtered']} unresolved or filtered</p>"
    )
    if graph.get("intent_flows"):
        parts.append(
            "<h2>Review declared intent</h2><p>Read each decision alongside its references. "
            "These groups do not establish execution order or test coverage.</p>"
        )
    for flow in graph.get("intent_flows", []):
        key = flow["decision"]
        parts.append(f'<article><a href="#{key}">{labels[key]}</a><dl>')
        for field in ("actors", "implementation", "tests", "dependencies"):
            refs = ", ".join(
                f'<a href="#{ref}">{labels[ref]}</a>' for ref in flow[field]
            )
            parts.append(f"<dt>{field.title()}</dt><dd>{refs or 'No reference'}</dd>")
        parts.append("</dl></article>")
    adjacent = defaultdict(list)
    for e in graph["edges"]:
        for direction, target, arrow in (
            ("source", "target", "→"),
            ("target", "source", "←"),
        ):
            key = e[target]
            ref = escape(e["path"]) + (f":{e['line']}" if e["line"] else "")
            adjacent[e[direction]].append(
                f'<li>{arrow} {escape(e["relation"])} <a href="#{key}">{labels[key]}</a> <small>{ref}</small></li>'
            )
    for n in sorted(graph["nodes"], key=lambda n: (n["kind"], n["label"])):
        key = n["id"]
        parts.append(
            f'<article id="{key}"><small>{escape(n["kind"])}</small><h2>{labels[key]}</h2><ul>'
        )
        parts.extend(adjacent.get(key, ["<li>No static links found</li>"]))
        parts.append("</ul></article>")
    return "\n".join(parts) + "</html>"
