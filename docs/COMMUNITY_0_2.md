# Berea Core 0.2 operator guide

This is a local, static toolkit. Install the reviewed checkout in a virtual environment with `python -m pip install .`. Use Python 3.11 or newer. The CLI requires no runtime packages. Store reports outside the source directory.

## Start with evidence

```sh
berea-community doctor .
berea-community scan . --analyzers auto --json-out ../scan.json
berea-community verify-evidence ../scan.json
berea-community map . --commit HEAD --json-out ../map.json --html-out ../map.html
```

Doctor lists applicable file shapes, prerequisites, opt-ins and executable presence. It never starts an analyzer. A scan adds coverage for every catalogued analyzer. A measured result requires positive input counts with no reported partial status. A ran status alone can represent an empty or partial adapter. Read analyzer limitations, inventory errors and source exclusions separately. A required scenario analyzer must be measured. A requested third-party tool can still be unavailable. External tools retain their separate consent requirements and have no sandbox guarantee.

## Declare and check product intent

Keep your own requirements and add [decision references](INTENT.md) to docs/ENGINEERING_INTENT.md. The twelve [constitutional articles](CONSTITUTION.md) travel with the static evaluator. A draft is a starting point for human review.

```sh
berea-community understand . --draft-out ../proposal.md
berea-community intent check .
berea-community constitution . --require tests --require complete-input
berea-community diff . --since HEAD~1 --commit HEAD --require-intent
```

The map combines admitted files, supported imports, route handlers, SQL references and decision links. A SwiftUI View declaration or a Next.js page file is a screen candidate. Literal single-argument fetch calls can link to a matching GET route. Declare optional actor links in docs/ACTORS.md as one line per relationship, for example `- Customer -> EI-001`. Files and edges may be ambiguous or missing. Follow the links in the standalone HTML index to inspect both directions. No scripts or remote assets are loaded. The map is disposable and provides no behavioural or permission verdict.

From 0.2.1, the HTML index groups each decision with its actors, implementation files, tests and direct decision dependencies. The JSON array `intent_flows` links these groups to existing nodes by ID. Follow the original edges for source locations. The `missing_references` list flags absent actor, implementation or test links within the admitted inputs. A decision may legitimately have no dependencies. The grouping supplies a reading order and makes no claim about runtime execution or test coverage.

Map snapshots allow 16,000 files, 64 MB in aggregate and 512 KB per file. The admitted text scope is further limited to 400 files, 300 KB each, 6 MB total. The output is capped at 8,192 nodes and 16,384 edges. Exclusions, filtered symbols and unresolved literal links are reported where detected. Keep maps, evidence and snapshots private. Paths, package names, actor labels, routes, questions and digests can all disclose design information.

## Supply offline advisories

```sh
berea-community scan . --advisories ../snapshot.json --json-out ../offline.json
berea-community diff . --since BASE --commit HEAD --advisories ../snapshot.json
```

Supply a reviewed local [OSV JSON](https://ossf.github.io/osv-schema/) record or array of records. Core neither downloads nor refreshes it. Capture the source and date separately. The scan records the canonical JSON digest. A synthetic example is shown below.

```json
[{"id":"EXAMPLE-1","aliases":["CVE-2099-12345"],"affected":[{"package":{"name":"example","ecosystem":"PyPI"},"versions":["1.0"]}]}]
```

This subset checks literal versions in requirements.txt pins and npm package-lock.json v2/v3 packages. PyPI names are normalised. It excludes withdrawn records. It cannot resolve dependencies, infer version ranges, verify feed authenticity or establish advisory reachability. Unsupported inputs or applicable unresolved ranges yield partial coverage. A feed with no supported explicit versions is refused. A snapshot is limited to 32 MiB and 25,000 records. Absence from a snapshot says nothing about other advisories.

Core retains CVE aliases and existing CWE labels. Its local [OWASP Top 10 2025](https://owasp.org/Top10/2025/) crosswalk groups selected observations under A01 (CWE-284), A02 (CWE-693 and CWE-1021), A03 (dependency observations) and A07 (CWE-306). This is a project classification, with no assertion of compliance or official endorsement.

## Gate a pull request

Start with [the example workflow](../examples/pull-request.yml). Replace REVIEWED_SHA with the full reviewed Core commit ID. Check out enough history to resolve both commits. The example compares the base to the proposed merge commit. Use contents-read permissions and the pull_request event. Keep the action itself pinned outside the untrusted project. The action runs isolated Python imports and only the built-in checks. It neither invokes project programs nor uploads a report. The report output is a runner-local path. Set require-intent to false until declarations are maintained.

The diff command scans both commits using the same local engine and optional snapshot. It compares occurrences by engine, file, kind, rule and subject. Moving a line alone preserves an observation. A frequency increase or stronger confidence can introduce one. Renames may look new and changes under identical keys can go unnoticed. A missing or newly changed intent record can also require review when the intent gate is enabled.

| Exit | Meaning for diff |
|---|---|
| 0 | No new observation reached the threshold and requested gates cleared |
| 1 | New threshold observation or intent review needed |
| 2 | Invalid input or inaccessible revision |
| 3 | Incomplete applicable checks, skipped source or no measured comparison inputs without an intent gate |

Use the [adapter and verification contract](../plugins/README.md) for integrations. Scan hashes check consistency. Release provenance and independent verification remain separate.
