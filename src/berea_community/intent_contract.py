# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Portable engineering intent contract. Only caller-admitted text enters this module."""
from collections import Counter, defaultdict
import hashlib
import json
import operator
from pathlib import PurePosixPath
import re

DOCUMENT = "docs/ENGINEERING_INTENT.md"
SCHEMA = "berea.engineering-intent.v1"
HEAD = re.compile(r"^##\s+(EI-\d{1,9})(?:\s+.+)?$")
FIELD = re.compile(r"^[-*]\s+([A-Za-z ]+?)\s*(?:—|:|\s-\s)\s*(.*)$")
NAME = r"[A-Za-z_][A-Za-z0-9_]{0,63}"
CONSTRAINT = re.compile(rf"({NAME})\s*(==|<=|>=|<|>)\s*(-?\d{{1,9}})")
BIND = re.compile(rf"^\s*(?:(?:public|private|static|final|export|internal|const|let|var|val)\s+)*"
                  rf"({NAME})(?:\s*:\s*\w+)?\s*=\s*(-?\d{{1,9}})\s*;?\s*$")
BUSINESS = re.compile(r"limit|maximum|minimum|quota|capacity|timeout|threshold|retries|allowance|duration|"
                      r"(?:^|_)(?:max|min)(?:_|[A-Z])", re.I)
OPS = {"==": operator.eq, "<=": operator.le, ">=": operator.ge, "<": operator.lt, ">": operator.gt}
FIELDS = {"intent and source", "decision and reason", "rule and assumptions", "acceptance check", "verification",
          "constraint", "predicate", "implementation", "tests", "depends on"}
CHOICES = ("keep", "revise", "unknown")
MAX_ROWS = 20
MAX_DECISIONS = 60
ANALYSIS_VERSION = 2
MAX_FILES = 400
MAX_BYTES = 6_000_000
MAX_FILE = 300_000
SUFFIX = {".py", ".swift", ".js", ".ts", ".tsx", ".jsx", ".kt", ".java", ".sql"}
DENY = re.compile(r"secret|credential|passwd|password|token|private.key|api.key|service.account|keystore", re.I)
IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z_0-9]{0,63}\b")
TEST = re.compile(r"\b(?:assert\w*|XCTAssert\w*|expect|require)\b")
EQUALITY_TEST = re.compile(rf"^\s*assert\s+({NAME})\s*==\s*(-?\d{{1,9}})\s*$")
RETURN = re.compile(rf"^\s*return\s+({NAME})\s*(==|<=|>=|<|>)\s*(-?\d{{1,9}})\s*;?\s*$")
REVERSED = re.compile(rf"^\s*return\s+(-?\d{{1,9}})\s*(==|<=|>=|<|>)\s*({NAME})\s*;?\s*$")
INVERSE = {"==": "==", "<": ">", ">": "<", "<=": ">=", ">=": "<="}
ARROW = re.compile(rf"^\s*(?:export\s+)?const\s+{NAME}\s*=\s*(?:\(({NAME})(?:\s*:\s*number)?\)|({NAME}))"
                   rf"\s*=>\s*({NAME})\s*(<=|>=|<|>)\s*(-?\d{{1,9}})\s*;?\s*$")
TYPED_TEST = re.compile(rf"^\s*(?:XCTAssertEqual\(\s*({NAME})\s*,\s*(-?\d{{1,9}})\s*\)"
                        rf"|expect\(\s*({NAME})\s*\)\.toBe\(\s*(-?\d{{1,9}})\s*\))\s*;?\s*$")
EXPORT = re.compile(rf"^export\s+const\s+({NAME})\s*=")
IMPORT = re.compile(rf"""^import\s*\{{\s*({NAME})\s*\}}\s*from\s*(['"])\./([\w.-]{{1,180}})\2\s*;?\s*$""")
ASSERT_CALL = re.compile(rf"^expect\(({NAME})\((-?\d{{1,9}})\)\)\.toBe\((true|false)\);?\s*$")
THROW_CALL = re.compile(rf"^if\s*\(\s*(!?)({NAME})\((-?\d{{1,9}})\)\s*\)\s*throw\s+(?:new\s+)?Error\(\s*\);?\s*$")
MODEL = re.compile(rf"\b(?:struct|class)\s+({NAME})\b[^{{]*\{{")
FIELD_TYPE = re.compile(rf"\b(?:var|let)\s+({NAME})\s*:\s*({NAME})")
LIST = re.compile(rf"\b(?:var|let)\s+({NAME})\s*:\s*\[\s*({NAME})\s*\]")
TOTAL = re.compile(rf"\b({NAME})\s*(?:\.filter\s*\{{([^{{}}]{{1,600}})\}}\s*)?"
                   rf"\.reduce\(\s*0(?:\.0)?\s*\)\s*\{{\s*\$0\s*\+\s*\$1\.({NAME})\s*\}}")
PROMISE = re.compile(r"\b(?:must|shall|never|at most|at least|no more than|exactly once)\b", re.I)
GUARD = re.compile(r"^\s*(?:if|guard|require|return)\s*\(?\s*(" + NAME + r")\s*(<=|>=|<|>)\s*(-?\d{1,9})\s*(?:\)|:|\{|else\b|$)")
OPERATIONS = {
    "COLLECTION_UNITS": (r"\b(?:currency|currencyCode|unit|unitCode)\b", r"\b(?:reduce|sum|SUM)\s*\(",
                         "Can records of different units reach the same aggregate?"),
    "REPEAT_DELIVERY": (r"\b(?:retry|retries|importBatch|webhook|redeliver)\b", r"\b(?:append|insert|extend|save)\s*\(",
                        "If delivery repeats, which record should exist exactly once?"),
    "TIME_BOUNDARY": (r"\b(?:deadline|expiresAt|dueDate)\b", r"\b(?:now|timeIntervalSince|Date)\b",
                      "Which time reference governs a late or repeated event?"),
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def role(path):
    p = PurePosixPath(path)
    if path == DOCUMENT:
        return "intent"
    parts = [s.lower() for s in p.parts]
    if (len(path) > 180 or not parts or p.is_absolute() or DENY.search(path)
            or any(c in path for c in "\n\r\t\\") or any(s.startswith(".") or s in {
                "node_modules", "vendor", "build", "dist", "fixtures", "archive", "pods", "third_party"
            } for s in parts)):
        return None
    if p.suffix.lower() not in SUFFIX:
        return "document" if p.name.lower() in {"requirements.md", "contracts.md", "architecture.md", "readme.md"} else None
    stem = p.stem.lower()
    if (any(s in {"test", "tests", "__tests__", "spec", "specs"} or s.endswith("tests") for s in parts[:-1])
            or stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec", "tests"))):
        return "test"
    return "source"


def parse(lines):
    rows, issues = {}, []
    current = None
    fence = None
    for n, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.startswith(("\x60\x60\x60", "~~~")):
            if fence is None:
                fence = line[:3]
            elif line.startswith(fence):
                fence = None
            continue
        if fence:
            continue
        if line.startswith("## "):
            current = None
            match = HEAD.fullmatch(line)
            if not match:
                if line.startswith("## EI"):
                    issues.append("INVALID_HEADING")
                continue
            key = match[1]
            if key in rows:
                issues.append("DUPLICATE_ID")
                continue
            if len(rows) >= MAX_DECISIONS:
                issues.append("DECISION_LIMIT")
                break
            current = rows[key] = {"line": n, "fields": {}, "body": [line]}
        elif current is not None:
            current["body"].append(line)
            field = FIELD.fullmatch(line)
            if field and field[1].lower() in FIELDS:
                name = field[1].lower()
                if name in current["fields"] or not field[2]:
                    issues.append("INVALID_OR_DUPLICATE_FIELD")
                current["fields"][name] = field[2].strip().strip("\x60")
    if fence:
        issues.append("UNCLOSED_FENCE")
    if not rows:
        issues.append("NO_DECISIONS")
    return rows, sorted(set(issues))


def code_lines(text, path):
    """Remove quoted values and comments before collecting lexical evidence."""
    if path.endswith(".py"):
        import io
        import tokenize
        try:
            lines = text.splitlines()
            for t in tokenize.generate_tokens(io.StringIO(text).readline):
                if t.type == tokenize.COMMENT:
                    lines[t.start[0]-1] = lines[t.start[0]-1][:t.start[1]]
                if t.type == tokenize.STRING:
                    for i in range(t.start[0]-1, t.end[0]):
                        lines[i] = ""
            return lines
        except (SyntaxError, tokenize.TokenError, IndexError, ValueError):
            return None
    if path.endswith(".sql"):
        text = re.sub(r"--[^\n]*", "", text)
    cleaned = re.sub(r'//[^\n]*|/\*.*?(?:\*/|\Z)|""".*?(?:"""|\Z)|"(?:\\.|[^"\\\n])*"|'
                     r"'(?:\\.|[^'\\\n])*'|\x60[^\x60]*\x60",
                     lambda m: " " + "\n"*m[0].count("\n"), text, flags=re.S)
    return cleaned.splitlines()


def direct_return(path, line):
    if match := RETURN.fullmatch(line):
        return match[1], match[2], int(match[3])
    if match := REVERSED.fullmatch(line):
        return match[3], INVERSE[match[2]], int(match[1])
    if path.endswith((".ts", ".tsx", ".js", ".jsx")):
        match = ARROW.fullmatch(line)
        if match and (match[1] or match[2]) == match[3]:
            return match[3], match[4], int(match[5])


def imported_check(files, source, line, test):
    """Only an explicit sibling import and one top-level assertion. No inferred resolution."""
    if (not test or test not in files or role(test) != "test" or not test.endswith((".js", ".ts"))
            or not source.endswith((".js", ".ts")) or PurePosixPath(source).parent != PurePosixPath(test).parent
            or len(files[test]) > 4096):
        return None
    raw = files[test].splitlines()
    if len(raw) != 2:
        return None
    source_lines = files[source].splitlines()
    if line > len(source_lines) or not ARROW.fullmatch(source_lines[line-1]):
        return None
    exported = EXPORT.match(source_lines[line-1])
    imported = IMPORT.fullmatch(raw[0])
    if not exported or not imported or exported[1] != imported[1] or PurePosixPath(source).name != imported[3]:
        return None
    masked = code_lines(files[test], test)
    if len(masked) != 2:
        return None
    statement = masked[1]
    if (match := ASSERT_CALL.fullmatch(statement)) and match[1] == exported[1]:
        return int(match[2]), match[3] == "true"
    if (match := THROW_CALL.fullmatch(statement)) and match[2] == exported[1]:
        return int(match[3]), bool(match[1])
    return None


def controls(comparison):
    """For integer comparison expressions the result can change only at a threshold."""
    expected = comparison["expected"]
    actual = comparison["actual"]
    points = {expected-1, expected, expected+1}
    if "actual_operator" in comparison:
        points.update((actual-1, actual, actual+1))
    rows = []
    for value in sorted(points):
        row = dict(input=value, allowed=OPS[comparison["operator"]](value, expected))
        if "actual_operator" in comparison:
            row["projected"] = OPS[comparison["actual_operator"]](value, actual)
        rows.append(row)
    return rows


def collections(swift, hashes, check):
    """Follow a direct typed collection from model fields into a sum, even across files."""
    models = defaultdict(list)
    sums = []
    for path, lines in swift.items():
        depth = 0
        current = None
        for n, line in enumerate(lines, 1):
            if n % 256 == 0:
                check()
            if len(line) > 4096:
                break
            start = MODEL.search(line)
            if depth == 0 and start:
                current = dict(path=path, line=n, fields={}, arrays=defaultdict(list))
                models[start[1]].append(current)
            if current:
                if depth == 1 or start:
                    for field in FIELD_TYPE.finditer(line):
                        current["fields"][field[1]] = (field[2], n)
                    for array in LIST.finditer(line):
                        current["arrays"][array[1]].append(array[2])
                for total in TOTAL.finditer(line):
                    sums.append((path, n, total[1], total[2] or "", total[3], current["arrays"]))
            depth += line.count("{")-line.count("}")
            if depth <= 0:
                current = None
    for path, n, name, predicate, field, arrays in sums:
        if len(arrays[name]) != 1 or len(models[arrays[name][0]]) != 1:
            continue
        model, = models[arrays[name][0]]
        fields = model["fields"]
        if field not in fields or fields[field][0] not in ("Double", "Int", "Float", "Decimal", "Int64"):
            continue
        unit_fields = {key: line for key, (_, line) in fields.items()
                       if key.lower() in ("currency","currencycode","unit","unitcode")}
        units = list(unit_fields.values())
        if unit_fields.keys() & set(IDENTIFIER.findall(predicate)):
            continue
        yield dict(id="RULE-"+digest([path, name, field, "direct_sum"])[:16], kind="TYPED_SUM",
                   reference=dict(path=path, line=n, sha256=hashes[path]),
                   dependency=dict(path=model["path"], line=units[0] if units else fields[field][1],
                                   sha256=hashes[model["path"]]), unit_field=bool(units),
                   question="Does the producer separate or convert different units before summing?" if units
                   else "Must all records share a common unit for this sum to be meaningful?")


def analyze(files, revision, *, skipped=0, check=lambda: None):
    """Return bounded evidence, without retaining text, secret values or code identifiers."""
    hashes = {path: hashlib.sha256(text.encode()).hexdigest() for path, text in files.items()}
    rows, issues = parse(files.get(DOCUMENT, "").splitlines())
    declarations = defaultdict(list)
    predicates = defaultdict(list)
    assertions = defaultdict(dict)
    expected_literals = defaultdict(list)
    mentions = defaultdict(dict)
    operations = []
    swift = {}
    unparsed = []
    words = set()
    for row in rows.values():
        fields = row["fields"]
        match = CONSTRAINT.fullmatch(fields.get("predicate", fields.get("constraint", fields.get("rule and assumptions", ""))))
        if "predicate" in fields and "constraint" in fields:
            issues.append("MULTIPLE_CONSTRAINTS")
            match = None
        if match:
            words.add(match[1])
        elif "constraint" in fields or "predicate" in fields:
            issues.append("UNSUPPORTED_CONSTRAINT")
        row["constraint"] = match
    for path in sorted(files):
        check()
        kind = role(path)
        if kind == "document":
            for number, line in enumerate(files[path].splitlines(), 1):
                if len(line) <= 1000 and PROMISE.search(line) and len(operations) < 1000:
                    operations.append((path, "DOCUMENTED_PROMISE", number, number))
            continue
        if kind not in {"source", "test"}:
            continue
        lines = code_lines(files[path], path)
        if lines is None:
            unparsed.append(path)
            continue
        if kind == "source" and path.endswith(".swift"):
            swift[path] = lines
        signals = {}
        for i, line in enumerate(lines, 1):
            if i % 256 == 0:
                check()
            if len(line) > 4096:
                unparsed.append(path)
                continue
            if kind == "source":
                direct = direct_return(path, line)
                if direct and not DENY.search(direct[0]):
                    predicates[direct[0]].append((path, i, direct[2], direct[1]))
                guard = GUARD.match(line)
                if guard and not direct and not DENY.search(guard[1]) and len(operations) < 1000:
                    operations.append((path, "BOUNDARY_CONDITION", i, i))
                match = BIND.fullmatch(line)
                if match and (match[1] in words or BUSINESS.search(match[1])) and not DENY.search(match[1]):
                    declarations[match[1]].append((path, i, int(match[2])))
                for tag, (left, right, _) in OPERATIONS.items():
                    # Direct Swift reductions are handled by collections(), including unit filters.
                    if tag == "COLLECTION_UNITS" and path.endswith(".swift") and ".reduce" in line and TOTAL.search(line):
                        continue
                    for index, regex in enumerate((left, right)):
                        if (tag, index) not in signals and re.search(regex, line):
                            signals[tag, index] = i
            if kind == "test":
                assertion = EQUALITY_TEST.fullmatch(line) if path.endswith(".py") else TYPED_TEST.fullmatch(line)
                if assertion:
                    name, value = (part for part in assertion.groups() if part is not None)
                    if name in words:
                        if len(expected_literals[name]) < 32:
                            expected_literals[name].append((path, i, int(value)))
                        else:
                            issues.append("ASSERTION_LIMIT")
            for word in words.intersection(IDENTIFIER.findall(line)):
                mentions[word].setdefault(path, i)
                if kind == "test" and TEST.search(line):
                    assertions[word].setdefault(path, i)
        for tag in OPERATIONS:
            if (tag, 0) in signals and (tag, 1) in signals:
                operations.append((path, tag, signals[tag, 0], signals[tag, 1]))
    if len(operations) >= 1000:
        issues.append("OPERATION_LIMIT")
    if unparsed:
        issues.append("PARTIAL_PARSE")
    if skipped:
        issues.append("PARTIAL_INPUT")
    decisions, assumptions = [], list(collections(swift, hashes, check))

    def anchor(path, line):
        return {"path": path, "line": line, "sha256": hashes[path]}

    for key, row in rows.items():
        check()
        fields, rule = row["fields"], row["constraint"]
        gaps = []
        dependencies = [s.strip() for s in fields.get("depends on", "").split(",") if s.strip()]
        if len(dependencies) > MAX_ROWS or any(k not in rows or k == key for k in dependencies):
            gaps.append("UNRESOLVED_DEPENDENCY")
        dependencies = sorted({k for k in dependencies if k in rows and k != key})
        paths, tests = [], []
        for field, kind, entries in (("implementation", "source", paths), ("tests", "test", tests)):
            target = fields.get(field)
            if target:
                if target not in hashes or role(target) != kind or target in unparsed:
                    gaps.append("UNRESOLVED_" + field.upper())
                else:
                    entries.append(anchor(target, 1))
        state, comparison = "UNRESOLVED", None
        linked_check = None
        if rule:
            name, op, number = rule.groups()
            pool = predicates if "predicate" in fields else declarations
            candidates = [c for c in pool[name] if "implementation" not in fields or c[0] == fields["implementation"]]
            if len(candidates) == 1:
                path, n, value, *operators = candidates[0]
                paths = [anchor(path, n)]
                comparison = {"operator": op, "expected": int(number), "actual": value}
                if operators:
                    comparison["actual_operator"] = operators[0]
                    mismatches = [trial for trial in controls(comparison) if trial["projected"] != trial["allowed"]]
                    if mismatches:
                        comparison["counterexample"] = mismatches[0]
                    agrees = not mismatches
                    linked_check = imported_check(files, path, n, fields.get("tests"))
                    if linked_check is not None:
                        value_in, expects = linked_check
                        ref = anchor(fields["tests"], 2)
                        tests[:] = [ref]
                        if OPS[op](value_in, int(number)) != expects:
                            comparison["test_disagreement"] = dict(reference=ref, input=value_in,
                                                                   asserted_value=str(expects).lower())
                            gaps.append("TEST_EXPECTATION_CONFLICT")
                else:
                    agrees = OPS[op](value, int(number))
                    for test_path, test_line, expected in expected_literals[name]:
                        if "tests" in fields and test_path != fields["tests"]:
                            continue
                        if expected != value or not OPS[op](expected, int(number)):
                            comparison["test_disagreement"] = dict(reference=anchor(test_path, test_line),
                                                                   asserted_value=expected)
                            gaps.append("TEST_EXPECTATION_CONFLICT")
                            break
                state = "STATIC_AGREEMENT" if agrees else "STATIC_CONFLICT"
            else:
                gaps.append("AMBIGUOUS_BINDING" if candidates else "NO_BINDING")
            for path, n in mentions[name].items():
                refs = tests if role(path) == "test" else paths
                if path in assertions[name]:
                    n = assertions[name][path]
                    refs[:] = [r for r in refs if r["path"] != path]
                if all(a["path"] != path for a in refs):
                    refs.append(anchor(path, n))
            if linked_check is None and not any(role(path) == "test" for path in mentions[name]):
                gaps.append("NO_TEST_REFERENCE")
            elif linked_check is None and not assertions[name]:
                gaps.append("NO_ASSERTION_REFERENCE")
        else:
            gaps.append("REVIEW_PROSE")
        for field in ("intent and source", "decision and reason", "rule and assumptions", "acceptance check"):
            if fields.get(field, "").lower().strip(". ") in ("", "unknown", "tbd"):
                gaps.append("MISSING_" + field.upper().replace(" ", "_"))
        if not paths:
            gaps.append("NO_IMPLEMENTATION_LINK")
        if not tests:
            gaps.append("NO_TEST_LINK")
        if "tests" in fields and rule and linked_check is None and fields["tests"] not in assertions[rule[1]]:
            gaps.append("DECLARED_TEST_ASSERTION_UNRESOLVED")
        if len(paths) > 4 or len(tests) > 3:
            gaps.append("REFERENCE_LIMIT")
        decisions.append(dict(id=key, declaration=anchor(DOCUMENT, row["line"]), depends_on=dependencies,
                              intent_sha256=digest(row["body"]), implementation=paths[:4], tests=tests[:3],
                              fields=sorted(fields), state=state, comparison=comparison, gaps=sorted(set(gaps)),
                              evidence_sha256=digest([paths, tests]), authority="DOCUMENTED_ONLY"))
    for name, bindings in sorted(declarations.items()):
        if name in words:
            continue
        for path, n, value in bindings:
            assumptions.append(dict(id="RULE-"+digest([path, name])[:16], kind="LITERAL_LIMIT",
                                    reference=anchor(path, n), value=value,
                                    question="Is this limit intentional, and which inputs must it govern?"))
    for name, bindings in sorted(predicates.items()):
        if name not in words:
            for index, (path, n, value, op) in enumerate(bindings):
                assumptions.append(dict(id="RULE-"+digest([path, name, "predicate", index])[:16],
                                        kind="RETURN_PREDICATE", reference=anchor(path, n), value=value, operator=op,
                                        question=f"Should the operation return true for inputs {op} {value}?"))
    prompts = {k: v[2] for k, v in OPERATIONS.items()}
    prompts.update(BOUNDARY_CONDITION="Which side of the limit includes equality? Check below, at and above it.",
                   DOCUMENTED_PROMISE="Is this documented obligation current? Which implementation and test enforce it?")
    occurrences = Counter()
    for path, tag, first, second in sorted(operations, key=lambda op: op[1] == "DOCUMENTED_PROMISE"):
        occurrences[path, tag] += 1
        assumptions.append(dict(id="RULE-"+digest([path, tag, occurrences[path, tag]])[:16], kind=tag,
                                reference=anchor(path, first), related_line=second, question=prompts[tag]))
    counts = Counter(a["id"] for a in assumptions)
    if any(v > 1 for v in counts.values()):
        issues.append("AMBIGUOUS_INFERENCE")
        assumptions = [a for a in assumptions if counts[a["id"]] == 1]
    if len(assumptions) > MAX_ROWS:
        issues.append("INFERENCE_LIMIT")
    return dict(schema=SCHEMA, analysis_version=ANALYSIS_VERSION, revision=revision, corpus_sha256=digest(hashes), decisions=decisions,
                assumptions=assumptions[:MAX_ROWS], issues=sorted(set(issues)),
                coverage=dict(files=len(files), skipped=skipped, partially_parsed=len(set(unparsed)),
                              tests_executed=0), release_authoritative=False)


def changes(before, after):
    def index(snapshot):
        return {r["id"]: r for r in snapshot["decisions"] + snapshot["assumptions"]}
    old, new = index(before), index(after)
    affected = defaultdict(set)
    for key in sorted(old.keys() | new.keys()):
        if key not in new:
            affected[key].add("REMOVED_OR_NO_LONGER_VISIBLE")
        elif key not in old:
            affected[key].add("INTRODUCED")
        elif "reference" in old[key]:
            if old[key].get("unit_field") is False and new[key].get("unit_field") is True:
                affected[key].add("UNIT_INTRODUCED_AT_PRODUCER")
            if old[key] != new[key]:
                affected[key].add("ASSUMPTION_INPUT_CHANGED")
        else:
            for field, label in (("intent_sha256", "DECISION_CHANGED"), ("evidence_sha256", "LINKED_EVIDENCE_CHANGED"),
                                 ("state", "RECONCILIATION_CHANGED"), ("gaps", "COVERAGE_CHANGED")):
                if old[key][field] != new[key][field]:
                    affected[key].add(label)
    # A fixed point handles transitive impact and cycles in a bounded decision set.
    for _ in range(len(new)):
        indirect = [k for k, r in new.items() if k not in affected and affected.keys() & set(r.get("depends_on", ()))]
        if not indirect:
            break
        for k in indirect:
            affected[k].add("DEPENDENCY_CHANGED")
    # Link only unique, byte-identical file moves. IDs and old answers remain revision-bound.
    def locations(index):
        found = defaultdict(list)
        for key, row in index.items():
            if "reference" in row:
                ref = row["reference"]
                found[row["kind"], ref["sha256"], ref["line"]].append(key)
        return found
    original, current = locations(old), locations(new)
    moves = {}
    for fingerprint, prior in original.items():
        targets = current.get(fingerprint, [])
        if len(prior) == len(targets) == 1 and prior[0] not in new and targets[0] not in old:
            source, target = prior[0], targets[0]
            if old[source]["reference"]["path"] != new[target]["reference"]["path"]:
                moves[target] = source
                affected[target].add("POSSIBLE_FILE_MOVE")
    return dict(base=before["revision"], revision=after["revision"], base_sha256=before["corpus_sha256"],
                possible_moves=moves,
                current_sha256=after["corpus_sha256"], baseline_issues=before["issues"],
                affected={k: sorted(v) for k, v in sorted(affected.items())})


def reconcile(current, history=()):
    """Keep receipts portable within the bounded evidence store, surfacing every cut."""
    report = _reconcile(current, history)
    if len(json.dumps(report, separators=(",", ":"))) <= 110_000:
        return report
    ranked = sorted(current["decisions"], key=lambda d: (
        d["state"] != "STATIC_CONFLICT" and "TEST_EXPECTATION_CONFLICT" not in d["gaps"], not d["gaps"]))
    issues = set(current["issues"]) | {"REPORT_LIMIT"}
    # Preserve the full transition index, falling back to endpoints only if necessary.
    for events in (report["history"], None):
        if events is None:
            if len(history) <= 1:
                break
            issues.add("HISTORY_LIMIT")
            events = [changes(history[0], current)]
        for count in range(len(ranked), -1, -1):
            coverage = dict(current["coverage"], decisions_omitted=len(ranked)-count)
            sample = dict(current, decisions=ranked[:count], coverage=coverage, issues=sorted(issues))
            report = _reconcile(sample, history, events=events)
            if len(json.dumps(report, separators=(",", ":"))) <= 110_000:
                return report
    raise ValueError("intent evidence exceeds portable bound")


def _reconcile(current, history, events=None):
    if events is None:
        chain = [*history, current]
        events = [changes(a, b) for a, b in zip(chain, chain[1:])]
    subjects = {row["id"]: row["question"] for row in current["assumptions"]}
    for row in current["decisions"]:
        if "TEST_EXPECTATION_CONFLICT" in row["gaps"]:
            subjects[row["id"]] = "The test expectation and the current rule or binding differ. Which value is intended?"
        elif row["state"] == "STATIC_CONFLICT":
            subjects[row["id"]] = "Should the declared constraint stand, or does the decision require revision?"
        elif row["gaps"]:
            subjects[row["id"]] = "Which source, acceptance condition or test resolves the missing evidence?"
    for event in events:
        for key in event["affected"]:
            subjects.setdefault(key, "Does this assumption still hold after the linked change?")
    if "NO_DECISIONS" in current["issues"]:
        subjects["BASELINE"] = "Which customer outcome and counterexample should establish the first decision?"
    basis = digest([current, events])
    questions = [dict(id=digest([basis, key, question]), subject=key, question=question)
                 for key, question in sorted(subjects.items())]
    # Standing inferred leads are advisory. Only documented gaps or changes affect the CI gate.
    pending = any(r["gaps"] or r["state"] != "STATIC_AGREEMENT" for r in current["decisions"])
    return {**current, "history": events, "questions": questions, "basis_sha256": basis,
            "review_required": bool(pending or current["issues"] or any(e["affected"] or e["baseline_issues"] for e in events)),
            "behaviour": "UNVERIFIED"}


def answer(report, question_id, choice):
    if choice not in CHOICES or not any(q["id"] == question_id for q in report["questions"]):
        raise ValueError("unknown or stale question or unsupported answer")
    return dict(schema="berea.intent-answer.v1", basis_sha256=report["basis_sha256"],
                revision=report["revision"], question_id=question_id, choice=choice, authority="LOCAL_RESPONSE_ONLY")


def draft(report):
    lines = ["# Engineering intent", "", "Candidate decisions for review. Check the indicated source before adoption.", ""]
    start = max((int(d["id"][3:]) for d in report["decisions"]), default=0)
    for i, rule in enumerate(report["assumptions"], start+1):
        path = rule["reference"]["path"]
        if not re.fullmatch(r"[\w ./-]+", path):
            continue
        lines.extend([f"## EI-{i:03d} {rule['kind'].replace('_', ' ').title()}",
                      f"- Intent and source — Inferred at {path} line {rule['reference']['line']}.",
                      "- Decision and reason — Unknown",
                      "- Rule and assumptions — " + (f"Observed literal {rule['value']}. " if "value" in rule else "") + rule["question"],
                      ("- Implementation — " if role(path) == "source" else "- Document — ") + path,
                      "- Acceptance check — Unknown",
                      "- Verification — Unverified", ""])
    if len(lines) == 4:
        lines.extend(["## EI-%03d Customer outcome" % (start+1), "- Intent and source — Unknown",
                      "- Rule and assumptions — Unknown", "- Acceptance check — Unknown"])
    return "\n".join(lines) + "\n"
