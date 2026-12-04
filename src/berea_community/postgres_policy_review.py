# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Static review of PostgreSQL access policy declared in SQL migrations.

The analyzer replays ``*.sql`` files in path order and builds a model of the
*declared end state*: tables, row-level-security switches, policies, privilege
grants and SECURITY DEFINER functions. It then reports access-policy patterns
that deserve verification.

Boundaries (all reported in ``limitations``):

* the model comes from repository SQL only. It says nothing about which
  migrations are applied to any database (see ``deployment_drift``);
* dynamic SQL (``EXECUTE format(...)``), statements inside ``DO`` blocks and
  objects created outside the scanned files are not modelled;
* every finding is a candidate with ``security_conclusion = not-established``.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .findings import normalize_finding

_IDENT = r'(?:"[^"]+"|[A-Za-z_][\w$]*)'
_QNAME = rf"{_IDENT}(?:\s*\.\s*{_IDENT})?"
_WRITE_PRIVILEGES = {"INSERT", "UPDATE", "DELETE", "TRUNCATE"}
_OPEN_ROLES = {"public", "anon"}
_TRUE_EXPR = re.compile(r"^\(*\s*(true|1\s*=\s*1)\s*\)*$", re.I)

_CREATE_TABLE = re.compile(rf"^CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?({_QNAME})", re.I)
_DROP_TABLE = re.compile(rf"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?({_QNAME})", re.I)
_RLS = re.compile(rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?({_QNAME})\s+(ENABLE|DISABLE|FORCE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY", re.I)
_CREATE_POLICY = re.compile(rf"^CREATE\s+POLICY\s+({_IDENT})\s+ON\s+({_QNAME})", re.I)
_ALTER_POLICY = re.compile(rf"^ALTER\s+POLICY\s+({_IDENT})\s+ON\s+({_QNAME})", re.I)
_DROP_POLICY = re.compile(rf"^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?({_IDENT})\s+ON\s+({_QNAME})", re.I)
_CREATE_FUNCTION = re.compile(rf"^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+({_QNAME})\s*\(", re.I)
_DROP_FUNCTION = re.compile(rf"^DROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?({_QNAME})", re.I)
_GRANT = re.compile(r"^(GRANT|REVOKE)\s+(?:GRANT\s+OPTION\s+FOR\s+)?(.+?)\s+ON\s+(.+?)\s+(?:TO|FROM)\s+(.+?)(?:\s+WITH\s+GRANT\s+OPTION|\s+CASCADE|\s+RESTRICT|\s+GRANTED\s+BY\s+.+)?$", re.I | re.S)


@dataclass
class _Policy:
    name: str
    table: str
    command: str
    roles: list[str]
    using: str | None
    check: str | None
    path: str
    line: int


@dataclass
class _Function:
    name: str
    security_definer: bool
    sets_search_path: bool
    returns_trigger: bool
    path: str
    line: int
    execute_revoked_from: set[str] = field(default_factory=set)
    execute_granted_to: set[str] = field(default_factory=set)


@dataclass
class _Table:
    name: str
    path: str
    line: int
    rls_enabled: bool = False
    write_grants: dict[str, tuple[str, int, set[str]]] = field(default_factory=dict)


def split_sql_statements(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line, statement)`` honouring comments, quotes and dollar quoting."""
    i, n = 0, len(text)
    line = 1
    start_line = None
    buffer: list[str] = []

    def flush():
        nonlocal buffer, start_line
        statement = "".join(buffer).strip()
        result = (start_line or line, statement) if statement else None
        buffer, start_line = [], None
        return result

    while i < n:
        ch = text[i]
        two = text[i:i + 2]
        if two == "--":
            end = text.find("\n", i)
            end = n if end == -1 else end
            i = end
            continue
        if two == "/*":
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            line += text.count("\n", i, end)
            i = end
            buffer.append(" ")
            continue
        if ch in "'\"":
            j = i + 1
            while j < n:
                if text[j] == ch:
                    if j + 1 < n and text[j + 1] == ch:
                        j += 2
                        continue
                    break
                j += 1
            j = min(j + 1, n)
            if start_line is None:
                start_line = line
            buffer.append(text[i:j])
            line += text.count("\n", i, j)
            i = j
            continue
        if ch == "$":
            tag = re.match(r"\$[A-Za-z_]*\$", text[i:])
            if tag:
                marker = tag.group(0)
                end = text.find(marker, i + len(marker))
                end = n if end == -1 else end + len(marker)
                if start_line is None:
                    start_line = line
                buffer.append(text[i:end])
                line += text.count("\n", i, end)
                i = end
                continue
        if ch == ";":
            item = flush()
            if item:
                yield item
            i += 1
            continue
        if ch == "\n":
            line += 1
        if start_line is None and not ch.isspace():
            start_line = line
        buffer.append(ch)
        i += 1
    item = flush()
    if item:
        yield item


def _name(raw: str) -> str:
    parts = [p.strip().strip('"') for p in re.split(r"\s*\.\s*", raw.strip())]
    if len(parts) == 1:
        parts = ["public", parts[0]]
    return ".".join(p.lower() for p in parts)


def _balanced(text: str, start: int) -> tuple[str, int]:
    """Return the parenthesised expression starting at ``text[start] == '('``."""
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch in "'\"":
            j = text.find(ch, i + 1)
            i = len(text) if j == -1 else j
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i].strip(), i + 1
        i += 1
    return text[start + 1:].strip(), len(text)


def _clause(statement: str, keyword: str) -> str | None:
    match = re.search(rf"\b{keyword}\s*\(", statement, re.I)
    if not match:
        return None
    return _balanced(statement, match.end() - 1)[0]


def _roles(text: str) -> list[str]:
    return sorted({r.strip().strip('"').lower() for r in text.split(",") if r.strip()})


def _policy_parts(statement: str) -> tuple[str | None, list[str] | None, str | None, str | None]:
    head = re.split(r"\b(?:USING|WITH\s+CHECK)\s*\(", statement, maxsplit=1, flags=re.I)[0]
    command = re.search(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", head, re.I)
    roles = re.search(r"\bTO\s+(.+?)\s*$", head, re.I | re.S)
    return (
        command.group(1).upper() if command else None,
        _roles(roles.group(1)) if roles else None,
        _clause(statement, "USING"),
        _clause(statement, r"WITH\s+CHECK"),
    )


def review_postgres_policies(root: str | Path) -> dict[str, Any]:
    """Review every SQL set under ``root``.

    SQL files in different directories usually target different databases (for
    example ``supabase/migrations`` and a service's own ``sql/``), so each
    directory is modelled separately and never borrows state from another.
    """
    root_path = Path(root)
    files = sorted(p for p in root_path.rglob("*.sql") if p.is_file() and not p.is_symlink())
    groups: dict[str, list[Path]] = {}
    for path in files:
        groups.setdefault(str(path.parent.relative_to(root_path)), []).append(path)

    findings: list[dict[str, Any]] = []
    sql_sets = []
    totals = {"sql_files": len(files), "tables": 0, "tables_with_rls": 0, "policies": 0, "security_definer_functions": 0}
    unmodelled = {"dynamic_sql": 0, "do_blocks": 0, "do_blocks_with_unresolved_dynamic_rls": 0}
    for directory, members in sorted(groups.items()):
        model = _model_sql_set(root_path, members)
        findings.extend(model.pop("findings"))
        for key in unmodelled:
            unmodelled[key] += model["unmodelled"][key]
        for key in ("tables", "tables_with_rls", "policies", "security_definer_functions"):
            totals[key] += model[key]
        sql_sets.append({"directory": directory, **model})

    supabase = review_supabase_config(root_path)
    findings.extend(supabase.pop("findings"))
    findings.sort(key=lambda f: (f["source_path"], f["line"] or 0, f["rule_id"]))
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_rule[finding["rule_id"]] = by_rule.get(finding["rule_id"], 0) + 1
    return {
        "schema": "berea.postgres-policy-review.v1",
        "model": {**totals, "uses_row_level_security": any(s["uses_row_level_security"] for s in sql_sets), "unmodelled": unmodelled, "sql_sets": sql_sets},
        "supabase": supabase,
        "findings": findings,
        "summary": {"findings": len(findings), "by_rule": dict(sorted(by_rule.items()))},
        "limitations": [
            "Declared end state from repository SQL replayed in path order; it does not show what is applied to any database.",
            "Each directory of SQL files is modelled as its own database.",
            "Statements inside DO blocks are read where they are literal; dynamic SQL is resolved only when table names appear as literals in the same block. Unresolved dynamic RLS lowers the confidence of missing-RLS findings.",
            "Function identity ignores argument signatures, so overloads are merged.",
            "Policy expressions are not evaluated; only literal always-true predicates are recognised.",
        ],
        "security_conclusion": "not-established",
    }


_DO_BODY = re.compile(r"^DO\s+(?:LANGUAGE\s+\w+\s+)?(\$[A-Za-z_]*\$)(.*)\1", re.I | re.S)
_STATEMENT_START = re.compile(r"\b(CREATE\s+(?:UNLOGGED\s+)?TABLE|ALTER\s+TABLE|CREATE\s+POLICY|ALTER\s+POLICY|DROP\s+POLICY|DROP\s+TABLE|GRANT|REVOKE|ALTER\s+DEFAULT\s+PRIVILEGES)\b", re.I)
_DYNAMIC_RLS = re.compile(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.I)
_API_ROLE = re.compile(r"\b(anon|authenticated|service_role)\b", re.I)


def _expand_do_block(line: int, statement: str) -> tuple[list[tuple[int, str]], str] | None:
    match = _DO_BODY.match(statement.strip())
    if not match:
        return None
    body = match.group(2)
    inner = []
    for offset, fragment in split_sql_statements(body):
        start = _STATEMENT_START.search(fragment)
        if start and not re.search(r"\bEXECUTE\b", fragment[:start.start()], re.I):
            inner.append((line + offset - 1 + fragment[:start.start()].count("\n"), fragment[start.start():]))
    return inner, body


def _model_sql_set(root_path: Path, files: list[Path]) -> dict[str, Any]:
    tables: dict[str, _Table] = {}
    policies: dict[tuple[str, str], _Policy] = {}
    functions: dict[str, _Function] = {}
    default_execute_revoked: set[str] = set()
    unmodelled = {"dynamic_sql": 0, "do_blocks": 0, "do_blocks_with_unresolved_dynamic_rls": 0}
    rls_statements = 0
    dynamic_rls_tables: list[tuple[str, str, int]] = []
    mentions_api_roles = False

    for path in files:
        rel = str(path.relative_to(root_path))
        text = path.read_text(encoding="utf-8", errors="replace")
        mentions_api_roles = mentions_api_roles or bool(_API_ROLE.search(text))
        statements: list[tuple[int, str]] = []
        for line, statement in split_sql_statements(text):
            expanded = _expand_do_block(line, statement)
            if expanded is None:
                statements.append((line, statement))
                continue
            unmodelled["do_blocks"] += 1
            inner, body = expanded
            statements.extend(inner)
            if re.search(r"\bEXECUTE\b", body, re.I) and _DYNAMIC_RLS.search(body):
                rls_statements += 1
                literals = {m.lower() for m in re.findall(r"'([A-Za-z_][\w$]*)'", body)}
                if literals:
                    dynamic_rls_tables.extend((name, rel, line) for name in sorted(literals))
                else:
                    unmodelled["do_blocks_with_unresolved_dynamic_rls"] += 1
        for line, statement in statements:
            compact = " ".join(statement.split())
            upper = compact.upper()

            if (m := _CREATE_TABLE.match(compact)):
                name = _name(m.group(1))
                tables.setdefault(name, _Table(name=name, path=rel, line=line))
            elif (m := _DROP_TABLE.match(compact)):
                name = _name(m.group(1))
                tables.pop(name, None)
                for key in [k for k in policies if k[0] == name]:
                    del policies[key]
            elif (m := _RLS.match(compact)):
                rls_statements += 1
                table = tables.setdefault(_name(m.group(1)), _Table(name=_name(m.group(1)), path=rel, line=line))
                action = " ".join(m.group(2).upper().split())
                if action == "ENABLE":
                    table.rls_enabled = True
                elif action == "DISABLE":
                    table.rls_enabled = False
            elif (m := _CREATE_POLICY.match(compact)):
                rls_statements += 1
                table = _name(m.group(2))
                policy_name = m.group(1).strip('"')
                command, roles, using, check = _policy_parts(compact[m.end():])
                policies[(table, policy_name)] = _Policy(policy_name, table, command or "ALL", roles or ["public"], using, check, rel, line)
            elif (m := _ALTER_POLICY.match(compact)):
                key = (_name(m.group(2)), m.group(1).strip('"'))
                if key in policies:
                    _, roles, using, check = _policy_parts(compact[m.end():])
                    policy = policies[key]
                    policy.roles = roles or policy.roles
                    policy.using = using if using is not None else policy.using
                    policy.check = check if check is not None else policy.check
                    policy.path, policy.line = rel, line
            elif (m := _DROP_POLICY.match(compact)):
                policies.pop((_name(m.group(2)), m.group(1).strip('"')), None)
            elif (m := _CREATE_FUNCTION.match(compact)):
                name = _name(m.group(1))
                body_free = re.sub(r"\$[A-Za-z_]*\$.*?\$[A-Za-z_]*\$", " ", compact, flags=re.S)
                if re.search(r"\bEXECUTE\s+(?:format\s*\(|'|\w+\s*\|\|)", compact, re.I):
                    unmodelled["dynamic_sql"] += 1
                previous = functions.get(name)
                functions[name] = _Function(
                    name=name,
                    security_definer=bool(re.search(r"\bSECURITY\s+DEFINER\b", body_free, re.I)),
                    sets_search_path=bool(re.search(r"\bSET\s+search_path\b", body_free, re.I)),
                    returns_trigger=bool(re.search(r"\bRETURNS\s+(?:event_)?trigger\b", body_free, re.I)),
                    path=rel, line=line,
                    execute_revoked_from=set(previous.execute_revoked_from) if previous else set(),
                    execute_granted_to=set(previous.execute_granted_to) if previous else set(),
                )
            elif (m := _DROP_FUNCTION.match(compact)):
                functions.pop(_name(m.group(1)), None)
            elif upper.startswith("ALTER DEFAULT PRIVILEGES") and "REVOKE" in upper and ("EXECUTE" in upper or " ALL " in upper) and "FUNCTIONS" in upper:
                default_execute_revoked.update(_roles(re.split(r"\bFROM\b", compact, flags=re.I)[-1]))
            elif upper.startswith("ALTER FUNCTION"):
                m2 = re.match(rf"^ALTER\s+FUNCTION\s+({_QNAME})", compact, re.I)
                if m2 and _name(m2.group(1)) in functions:
                    fn = functions[_name(m2.group(1))]
                    if re.search(r"\bSET\s+search_path\b", compact, re.I):
                        fn.sets_search_path = True
                    if re.search(r"\bSECURITY\s+INVOKER\b", compact, re.I):
                        fn.security_definer = False
                    if re.search(r"\bSECURITY\s+DEFINER\b", compact, re.I):
                        fn.security_definer = True
            elif (m := _GRANT.match(compact)):
                _apply_grant(m, tables, functions, rel, line)

    rls_inferred = 0
    for name, _rel, _line in dynamic_rls_tables:
        table = tables.get(f"public.{name}")
        if table and not table.rls_enabled:
            table.rls_enabled = True
            rls_inferred += 1
    uses_rls = rls_statements > 0
    findings = _findings(
        tables, policies, functions, default_execute_revoked, uses_rls,
        api_exposed=uses_rls or mentions_api_roles,
        unresolved_dynamic_rls=unmodelled["do_blocks_with_unresolved_dynamic_rls"] > 0,
    )
    return {
        "sql_files": len(files),
        "tables": len(tables),
        "tables_with_rls": sum(1 for t in tables.values() if t.rls_enabled),
        "tables_with_rls_inferred_from_dynamic_sql": rls_inferred,
        "policies": len(policies),
        "security_definer_functions": sum(1 for f in functions.values() if f.security_definer),
        "uses_row_level_security": uses_rls,
        "unmodelled": unmodelled,
        "findings": findings,
    }


def _apply_grant(match: re.Match[str], tables: dict[str, _Table], functions: dict[str, _Function], rel: str, line: int) -> None:
    verb = match.group(1).upper()
    if re.match(r"^REVOKE\s+GRANT\s+OPTION\s+FOR\b", match.group(0), re.I):
        return
    privileges = {re.sub(r"\s*\(.*?\)", "", p).strip().upper().replace(" PRIVILEGES", "") for p in match.group(2).split(",")}
    target = match.group(3).strip()
    roles = set(_roles(match.group(4)))
    upper_target = target.upper()

    if upper_target.startswith(("FUNCTION", "ROUTINE", "ALL FUNCTIONS", "ALL ROUTINES")):
        if not privileges.intersection({"EXECUTE", "ALL"}):
            return
        if upper_target.startswith("ALL "):
            selected = list(functions.values())
        else:
            names = [re.sub(r"\(.*$", "", part).strip() for part in re.split(r",(?![^(]*\))", re.sub(r"^(FUNCTION|ROUTINE)\s+", "", target, flags=re.I))]
            selected = [functions[_name(n)] for n in names if n and _name(n) in functions]
        for fn in selected:
            if verb == "REVOKE":
                fn.execute_revoked_from.update(roles)
                fn.execute_granted_to.difference_update(roles)
            else:
                fn.execute_granted_to.update(roles)
                fn.execute_revoked_from.difference_update(roles)
        return

    if upper_target.startswith(("SCHEMA", "SEQUENCE", "ALL SEQUENCES", "DATABASE", "TYPE", "DOMAIN", "LANGUAGE", "FOREIGN", "TABLESPACE", "LARGE OBJECT", "PARAMETER")):
        return
    writes = _WRITE_PRIVILEGES if "ALL" in privileges else privileges & _WRITE_PRIVILEGES
    if not writes:
        return
    if upper_target.startswith("ALL TABLES IN SCHEMA"):
        schemas = set(_roles(re.sub(r"^ALL\s+TABLES\s+IN\s+SCHEMA\s+", "", target, flags=re.I)))
        selected_tables = [t for t in tables.values() if t.name.split(".")[0] in schemas]
    else:
        names = [n for n in re.sub(r"^TABLE\s+", "", target, flags=re.I).split(",") if n.strip()]
        selected_tables = [tables[_name(n)] for n in names if _name(n) in tables]
    for table in selected_tables:
        for role in roles:
            if verb == "GRANT":
                existing = table.write_grants.get(role)
                table.write_grants[role] = (rel, line, (existing[2] if existing else set()) | writes)
            elif role in table.write_grants:
                remaining = table.write_grants[role][2] - writes
                if remaining:
                    table.write_grants[role] = (table.write_grants[role][0], table.write_grants[role][1], remaining)
                else:
                    del table.write_grants[role]


def _candidate(rule: str, title: str, path: str, line: int, subject: str, confidence: str, evidence: dict[str, Any]) -> dict[str, Any]:
    return normalize_finding(
        kind="database-policy-candidate", rule_id=rule, title=title, source_path=path, line=line,
        subject=subject, evidence=evidence, confidence=confidence, engine="berea-postgres-policy",
        tags=["database-access-policy"], standards=["CWE-284"] if not rule.startswith("PG-FN-001") else ["CWE-426"],
    )


def _findings(tables, policies, functions, default_execute_revoked, uses_rls, *, api_exposed: bool, unresolved_dynamic_rls: bool) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    policies_by_table: dict[str, list[_Policy]] = {}
    for policy in policies.values():
        policies_by_table.setdefault(policy.table, []).append(policy)

    for table in tables.values():
        if not table.name.startswith("public."):
            continue
        if uses_rls and not table.rls_enabled:
            findings.append(_candidate(
                "PG-RLS-001", f"Table {table.name} has no row level security enabled in the declared schema",
                table.path, table.line, table.name, "weak" if unresolved_dynamic_rls else "moderate",
                {
                    "table": table.name,
                    "policies_declared": len(policies_by_table.get(table.name, [])),
                    "dynamic_rls_unresolved_in_this_sql_set": unresolved_dynamic_rls,
                },
            ))
        if table.rls_enabled and not policies_by_table.get(table.name):
            findings.append(_candidate(
                "PG-RLS-002", f"Table {table.name} enables row level security but declares no policy (deny-all for non-owners)",
                table.path, table.line, table.name, "weak", {"table": table.name},
            ))
        for role in sorted(_OPEN_ROLES.intersection(table.write_grants)):
            path, line, privileges = table.write_grants[role]
            findings.append(_candidate(
                "PG-GRANT-001", f"Write privilege on {table.name} is granted to {role}",
                path, line, f"{table.name}:{role}", "strong" if not table.rls_enabled else "moderate",
                {"table": table.name, "role": role, "privileges": sorted(privileges), "rls_enabled": table.rls_enabled},
            ))

    for policy in policies.values():
        if set(policy.roles) <= {"service_role", "postgres", "supabase_admin"}:
            continue
        open_check = policy.check is not None and bool(_TRUE_EXPR.match(policy.check))
        open_using = policy.using is not None and bool(_TRUE_EXPR.match(policy.using))
        evidence = {"table": policy.table, "policy": policy.name, "command": policy.command, "roles": policy.roles, "using": policy.using, "with_check": policy.check}
        writes = policy.command in {"INSERT", "UPDATE", "DELETE", "ALL"}
        unrestricted_write = (
            (policy.command in {"INSERT", "UPDATE", "ALL"} and open_check)
            or (policy.command in {"UPDATE", "DELETE", "ALL"} and open_using and (policy.check is None or open_check))
        )
        if writes and unrestricted_write:
            findings.append(_candidate(
                "PG-RLS-003", f"Policy {policy.name} on {policy.table} allows {policy.command} with an always-true predicate",
                policy.path, policy.line, f"{policy.table}:{policy.name}", "strong", evidence,
            ))
        elif policy.command in {"SELECT", "ALL"} and open_using and _OPEN_ROLES.intersection(policy.roles):
            findings.append(_candidate(
                "PG-RLS-004", f"Policy {policy.name} on {policy.table} lets {', '.join(sorted(_OPEN_ROLES.intersection(policy.roles)))} read every row",
                policy.path, policy.line, f"{policy.table}:{policy.name}", "moderate", evidence,
            ))

    for fn in functions.values():
        if not fn.security_definer:
            continue
        if not fn.sets_search_path:
            findings.append(_candidate(
                "PG-FN-001", f"SECURITY DEFINER function {fn.name} does not pin search_path",
                fn.path, fn.line, fn.name, "strong", {"function": fn.name},
            ))
        if fn.returns_trigger or not api_exposed:
            continue
        revoked = fn.execute_revoked_from | default_execute_revoked
        callable_by = sorted(
            role for role in _OPEN_ROLES
            if role in fn.execute_granted_to or (role not in revoked and "public" not in revoked)
        )
        if callable_by:
            findings.append(_candidate(
                "PG-FN-002", f"SECURITY DEFINER function {fn.name} has no declared EXECUTE revocation for {', '.join(callable_by)}",
                fn.path, fn.line, fn.name, "strong" if set(callable_by) & fn.execute_granted_to else "moderate",
                {"function": fn.name, "callable_by": callable_by, "explicitly_granted": sorted(fn.execute_granted_to & _OPEN_ROLES)},
            ))
    return findings


def review_supabase_config(root: str | Path) -> dict[str, Any]:
    """Inventory Supabase Edge Function JWT verification settings."""
    root_path = Path(root)
    config = root_path / "supabase" / "config.toml"
    functions_dir = root_path / "supabase" / "functions"
    declared = sorted(
        p.name for p in functions_dir.iterdir()
        if p.is_dir() and not p.name.startswith(("_", "."))
    ) if functions_dir.is_dir() else []
    result: dict[str, Any] = {"config_present": config.is_file(), "edge_functions": [], "findings": []}
    settings: dict[str, Any] = {}
    if config.is_file():
        try:
            settings = (tomllib.loads(config.read_text(encoding="utf-8")).get("functions") or {})
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            result["config_error"] = f"{type(exc).__name__}: {exc}"
    for name in sorted(set(declared) | set(settings)):
        entry = settings.get(name) if isinstance(settings.get(name), dict) else None
        verify = entry.get("verify_jwt") if entry else None
        result["edge_functions"].append({
            "name": name,
            "source_present": name in declared,
            "verify_jwt": verify,
            "verify_jwt_explicit": verify is not None,
        })
        if verify is False:
            result["findings"].append(normalize_finding(
                kind="platform-configuration-candidate", rule_id="SUPA-FN-001",
                title=f"Edge Function {name} disables platform JWT verification; it must authenticate callers itself",
                source_path="supabase/config.toml", line=None, subject=name,
                evidence={"function": name, "verify_jwt": False}, confidence="moderate",
                engine="berea-postgres-policy", tags=["platform-configuration"], standards=["CWE-306"],
            ))
        elif verify is None and name in declared and config.is_file():
            result["findings"].append(normalize_finding(
                kind="platform-configuration-candidate", rule_id="SUPA-FN-002",
                title=f"Edge Function {name} has no explicit verify_jwt setting; the deployed value is whatever the last deploy used",
                source_path="supabase/config.toml", line=None, subject=name,
                evidence={"function": name}, confidence="weak",
                engine="berea-postgres-policy", tags=["platform-configuration"],
            ))
    return result
