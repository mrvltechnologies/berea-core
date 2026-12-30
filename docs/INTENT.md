# Engineering intent v1

The 0.2.0 source defines an open, local interchange between a repository, reviewers and CI. Any tool may create and check the record. Continue to use your own requirements, design records and test framework.

## Boundary

| Capability | Open Core | Optional platform services |
|---|---|---|
| Reconstruction | Parse decisions, draft candidate rules and link their sources | Combine application knowledge and history across investigations |
| History | Local Git comparisons and bounded first-parent chronology | Retain scoped impact across revision events |
| Business rules | Extract literal constraints and possible operational assumptions | Choose investigations from the affected journeys |
| Assumptions | Stable IDs, inputs and dependencies | Maintain project-specific evidence and review history |
| Invalidation | Compare declarations, source, test references and dependency changes | Route affected work through the investigation planner |
| Reconciliation | Static consistency, contradictions, missing evidence | Correlate with approved cases and fresh authorised observations |
| Clarification | Local questions and revision-bound responses | Authenticated, signed decisions and follow-up |
| Continuous checks | Repeatable CLI and CI exit codes | Persistent revision monitoring and reassessment |

The standalone contract, local checks and synthetic examples belong to the public edition. No service, provider, private module or account is required. Optional services can consume these results. They cannot turn a source inference into a verified customer outcome.

## Record

Use UTF-8 Markdown in `docs/ENGINEERING_INTENT.md`. Keep existing prose. Give each decision a stable heading and include references to its origin. For example,

```markdown
## EI-001 Booking capacity
- Intent and source — A group may reserve up to five seats. See requirements §2.
- Decision and reason — A larger group needs a separate coach.
- Rule and assumptions — All trips use the same vehicle.
- Acceptance check — Accept five seats and refuse six.
- Verification — See the booking boundary test.
- Constraint — seat_limit == 5
- Implementation — src/booking.py
- Tests — tests/test_booking.py
```

One optional constraint per decision compares a named integer constant using ==, >=, <=, > or <. Exact repository-relative path references are optional. `- Depends on — EI-001` links another decision. The scanner treats text as untrusted data. Approval words in a file never establish authority.

For a direct true/false function returning a comparison, use `- Predicate — seats <= 5` in place of Constraint. A supported line looks like `return seats < 5`. The checker projects inputs immediately below, at and above both integer thresholds. In this example the distinguishing input is 5. No function is invoked. The developer must check that a true return actually means acceptance. Dynamic expressions, floating point, aliases, type conversions and control flow require separate review.

## Use from a checkout

```sh
berea-community understand . --draft-out ../proposed-intent.md
berea-community assumptions .
berea-community intent check .
berea-community changes . --since main --commit HEAD
berea-community verify . --commit HEAD --history 3
berea-community intent answer . --question-id QUESTION_ID --choice revise --json-out ../answer.json
berea-community verify . --answer-file ../answer.json
```

Run the answer command with the same snapshot and comparison options that generated the question. Choices are `keep`, `revise` and `unknown`. A response expresses a preference. It cannot clear a conflict, grant owner authority or modify the application. Updating a reviewed decision requires an ordinary source change. A response from another revision or evidence set is rejected. Explicit outputs must be new files.

The first three discovery views (`understand`, `assumptions` and `changes`) share one JSON contract. Inspect `decisions`, `assumptions`, `history`, `questions`, `issues` and `coverage`. A local checkout needs no Git subprocess by default. A pinned comparison uses only local Git. Use `--since` for an endpoint comparison or `--history 1` through `--history 5` with `--commit` for available first-parent transitions. An endpoint diff can miss a reverted change. Removed references are recorded as missing or no longer visible. Each snapshot has a revision or a null working-tree identity plus an admitted-content digest.

For CI, run `berea-community verify . --commit HEAD --since BASE_SHA` on each change. Exit 1 from `verify` or `intent check` requests review of a gap, unresolved decision, partial input, disagreement or changed dependency. A changed decision needs review even if the new implementation agrees. Recheck against the accepted baseline following ordinary human review. Standing inferred leads are advisory. Exit 2 means invalid input or unsuccessful analysis. Exit 0 covers only the requested static checks. No command certifies runtime behaviour.

## Interpretation and limits

- `DOCUMENTED_ONLY` records provenance. `STATIC_AGREEMENT` and `STATIC_CONFLICT` describe a specific literal or return expression. A stale Python literal assertion can disagree independently of this state. Test references and assertion cues do not demonstrate execution or correctness. Unstructured prose remains unresolved.
- The checker recognises selected direct integer assignments and returns, lexical limit names, branch boundaries, co-located aggregate/unit, retry/write and time references, and obligation cues in selected design documents. Cross-file name matches are provisional. Repeated declarations and unsupported conditions need review.
- Snapshots use the existing Core materialisation policy. The intent index selects up to 400 eligible files, 300,000 bytes each and 6 MB total, with up to 60 decisions and 20 inferred rules. It excludes hidden, generated, vendor and secret-like names. It samples source and test references. Bounds, parse gaps and unresolved dependencies appear in the report. Whole-file digests conservatively flag unrelated edits in linked files. History follows explicit decision dependencies, including cycles, within that window.
- Outputs include paths, IDs, location hashes, numeric values, generated questions and related evidence. Review locally before sharing. No telemetry, uploaded code, model calls, execution, monitoring daemon or automatic writes to the target are required.


For a direct Swift typed collection and simple `reduce(0)` sum, the checker also follows the named numeric field back to a unique model declaration. A unit or currency field added to that producer can flag an unchanged consumer for review. This association cannot tell whether a caller already filters or converts the records. For a declared literal binding, a direct Python `assert name == integer`, Swift `XCTAssertEqual(name, integer)` or JavaScript/TypeScript `expect(name).toBe(integer)` can identify a stale test expectation even when implementation and declaration agree.

## Analysis revision 2

Reversed literal returns such as `return 5 >= seats` and single-argument numeric comparisons in JavaScript and TypeScript arrows such as `const allowed = (seats: number) => seats <= 5` are also recognised. Only the direct comparison is projected. No inferred type or surrounding control path is verified.

History may show a possible move for an inferred rule when a unique file digest, line and rule kind match across a path change. A copy or move is never treated as approval. Review the new ID. Answers remain bound to the original revision and evidence.

The report reserves at most 110,000 compact JSON bytes for portable storage. When necessary, conflicts take priority. Check `REPORT_LIMIT` and `coverage.decisions_omitted` for omitted admitted decisions. `DECISION_LIMIT` separately indicates headings beyond the 60-decision intake. `HISTORY_LIMIT` indicates a fallback to endpoints. `ASSERTION_LIMIT` flags more than 32 literal assertions for one name. Each limit requires review. Recreate local answers after an analysis version change.

For one direct exported JavaScript or TypeScript arrow predicate, an explicitly linked two-line sibling test may also count as an assertion reference. The first line must use a single named import with the exact filename and extension. The second must check a literal integer with `expect(allowed(5)).toBe(true)` or a direct `if (!allowed(5)) throw Error('rejected')`. A mismatched expected boolean is reported against the declaration. Aliases, arbitrary test runners and nested calls require separate evidence. No test is executed by this check.
