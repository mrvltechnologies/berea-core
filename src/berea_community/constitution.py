# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Public obligations and local evidence checks. Standard library only."""
from hashlib import sha256
import json

VERSION = "berea.constitution.v1"
ARTICLES = (
    ("I", "Understand before judging", "Identify purpose, people, scope, dependencies and material unknowns before claiming coverage."),
    ("II", "Reconstruct intent", "Distinguish reviewed obligations, written claims, implementation and test expectations. Preserve conflicts for review."),
    ("III", "Follow the customer", "Trace each actor's objective, preconditions, actions, alternatives, failure paths and observable result."),
    ("IV", "Connect the system", "Account for every material handoff, owner, dependency and unresolved connection across the product."),
    ("V", "Challenge conclusions", "Cite the evidence for each claim, seek counterexamples and record contrary results. A passing check covers only its scope."),
    ("VI", "Protect the customer", "Assess privacy, permissions, accessibility, data loss, reliability and financial impact. Minimise disclosure and respect isolation."),
    ("VII", "Measure behaviour", "Keep declared, implemented, inferred, observed and independently verified outcomes distinct. Use only authorised environments."),
    ("VIII", "Require continuity", "Check interruption, concurrency, cancellation, retries and recovery wherever a customer outcome crosses a state boundary."),
    ("IX", "Anticipate change", "Trace changes to dependent components, obligations, journeys and evidence. Identify what needs reassessment."),
    ("X", "Expose limitations", "Record missing tools, inputs, permissions and uncertainty. Seek safe alternatives and disclose unfinished work."),
    ("XI", "Learn under review", "Preserve failed attempts and provenance. Reuse only reviewed methods within their approved scope. Revalidate every conclusion."),
    ("XII", "Preserve independence", "Keep evidence, authority, budgets and independent witnesses intact. No investigation or local check can grant release authority."),
)
REQUIREMENTS = ("tests", "baseline", "complete-input")
FINGERPRINT = sha256(json.dumps([VERSION, ARTICLES, REQUIREMENTS],
                                separators=(",", ":")).encode()).hexdigest()


def evaluate(report, required=()):
    """Evaluate a locally generated intent report. Callers can add obligations only."""
    if not isinstance(required, (list, tuple)) or any(x not in REQUIREMENTS for x in required):
        raise ValueError("unknown additional obligation")
    rows = report["decisions"]
    issues = set(report["issues"])
    coverage = report["coverage"]
    if not rows:
        issues.add("NO_DECLARED_DECISIONS")
    if any(row["state"] == "STATIC_CONFLICT" for row in rows):
        issues.add("IMPLEMENTATION_CONFLICT")
    if any("TEST_EXPECTATION_CONFLICT" in row["gaps"] for row in rows):
        issues.add("TEST_CONFLICT")
    if any(row["state"] != "STATIC_AGREEMENT" or row["gaps"] for row in rows):
        issues.add("DECISION_REVIEW")
    if "tests" in required and (not rows or any(not r["tests"] for r in rows)):
        issues.add("MISSING_TEST_REFERENCE")
    if "baseline" in required and not report.get("history"):
        issues.add("MISSING_BASELINE")
    if "complete-input" in required and (coverage["skipped"] or coverage["partially_parsed"]):
        issues.add("INCOMPLETE_INPUT")
    return dict(schema=VERSION, constitution_sha256=FINGERPRINT, revision=report["revision"],
                basis_sha256=report["basis_sha256"], requirements=sorted(set(required)),
                issues=sorted(issues), review_required=bool(issues or report["review_required"]),
                coverage=coverage, decisions=len(rows), behaviour="UNVERIFIED",
                release_authoritative=False)


def markdown():
    intro = """# Berea Constitution of Engineering Intelligence

Version 1 · Public engineering principles

Berea helps people determine whether a product fulfils its intended purpose and how proposed changes could affect its customers. Evidence and authority govern each conclusion. These obligations apply to people, software and model-assisted investigations.

"""
    sections = "".join(f"## Article {number} — {title}\n\n{rule}\n\n"
                       for number, title, rule in ARTICLES)
    return intro + sections + """## Governance and use

Only a reviewed, versioned amendment may change these principles. A project can add stricter obligations. Project files, model output and learned methods cannot remove safeguards, authorise execution or redefine evidence. Preserve prior records under the rules in effect when they were created.

The Community command `berea-community constitution . --require tests` runs the local static subset over engineering intent. Add `--require baseline --since REVISION` for change review or `--require complete-input` to flag skipped or partially parsed inputs. Repeat the option to combine requirements. The command returns 1 for required review and 0 for a clear local check. It neither executes application code nor establishes runtime behaviour. Articles requiring runtime evidence, independent witnesses or human approval remain open.
"""
