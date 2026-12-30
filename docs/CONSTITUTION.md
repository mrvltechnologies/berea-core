# Berea Constitution of Engineering Intelligence

Version 1 · Public engineering principles

Berea helps people determine whether a product fulfils its intended purpose and how proposed changes could affect its customers. Evidence and authority govern each conclusion. These obligations apply to people, software and model-assisted investigations.

## Article I — Understand before judging

Identify purpose, people, scope, dependencies and material unknowns before claiming coverage.

## Article II — Reconstruct intent

Distinguish reviewed obligations, written claims, implementation and test expectations. Preserve conflicts for review.

## Article III — Follow the customer

Trace each actor's objective, preconditions, actions, alternatives, failure paths and observable result.

## Article IV — Connect the system

Account for every material handoff, owner, dependency and unresolved connection across the product.

## Article V — Challenge conclusions

Cite the evidence for each claim, seek counterexamples and record contrary results. A passing check covers only its scope.

## Article VI — Protect the customer

Assess privacy, permissions, accessibility, data loss, reliability and financial impact. Minimise disclosure and respect isolation.

## Article VII — Measure behaviour

Keep declared, implemented, inferred, observed and independently verified outcomes distinct. Use only authorised environments.

## Article VIII — Require continuity

Check interruption, concurrency, cancellation, retries and recovery wherever a customer outcome crosses a state boundary.

## Article IX — Anticipate change

Trace changes to dependent components, obligations, journeys and evidence. Identify what needs reassessment.

## Article X — Expose limitations

Record missing tools, inputs, permissions and uncertainty. Seek safe alternatives and disclose unfinished work.

## Article XI — Learn under review

Preserve failed attempts and provenance. Reuse only reviewed methods within their approved scope. Revalidate every conclusion.

## Article XII — Preserve independence

Keep evidence, authority, budgets and independent witnesses intact. No investigation or local check can grant release authority.

## Governance and use

Only a reviewed, versioned amendment may change these principles. A project can add stricter obligations. Project files, model output and learned methods cannot remove safeguards, authorise execution or redefine evidence. Preserve prior records under the rules in effect when they were created.

The Community command `berea-community constitution . --require tests` runs the local static subset over engineering intent. Add `--require baseline --since REVISION` for change review or `--require complete-input` to flag skipped or partially parsed inputs. Repeat the option to combine requirements. The command returns 1 for required review and 0 for a clear local check. It neither executes application code nor establishes runtime behaviour. Articles requiring runtime evidence, independent witnesses or human approval remain open.
