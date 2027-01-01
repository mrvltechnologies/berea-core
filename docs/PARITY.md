# Community parity policy

Community development proceeds alongside the private engine, not after it. Parity means shared, eligible capabilities and compatible evidence semantics, not identical editions or a promise of identical results.

For every private change, assess the public impact in the same development cycle:
1. Classify it as eligible, needs adaptation/review, or private-only, with a reason.
2. For eligible fixes and features, prepare a reviewed community patch and tests, or record an explicit tracked deferral with an owner and next review point.
3. Preserve local-first, standard-library-only default operation, explicit third-party/network opt-ins, evidence provenance and honest coverage limits.
4. Review the complete public dependency closure, license, privacy and security boundaries. Never mirror private repositories, application source/evidence, credentials, provider policies or proprietary learning state.
5. Verify the public patch before merging and publish versioned packages through the existing signed release process. Record the released version separately from repository main.

A private development handoff should include the public disposition, patch/issue reference, verification status and release status. A community PR should state what is shared or adapted and what remains absent. A missing source revision is a blocker to claiming implementation parity, not a reason to silently mark it complete.

## 0.2.0 source disposition

The [Community guide](COMMUNITY_0_2.md) covers local coverage states, data-only adapters, offline advisory inputs, static source relationships, intent checks and Git comparisons. These are public implementations. Private orchestration, retained memory, model selection, privileged workers, runtime evidence, learning corpora and evaluation results stay outside this package. A package inventory check rejects unexpected modules. No change in this checkout establishes hosted release status.

## Current capability matrix

| Capability | Community status | Next action |
|---|---|---|
| Engineering intent | 0.2.0 source [v1 contract and checker](INTENT.md), local clarification, revision history, decision dependencies and CI status | Review portability and evidence compatibility before signing a release. Service authentication, private memory, adaptive routing and owner signatures remain separate. |
| Repository orientation | Scan inventory; bounded orientation (admitted files, languages, limits) in `investigate` and `explore` | Reconcile further with the private orientation when it changes |
| Evidence prioritisation | Question-dependent: need (value, enforcement, intent, expected, state) against region profile; contrast clauses and hyphenated concepts in `investigate` and `explore` (0.1.0a3 source) | Compare against private valuation each cycle |
| Run-scoped memory | `explore`: regions read, symbols declared and used, facet state; no region read twice (0.1.0a3 source) | Port further private memory features only if model-free |
| Coverage and abstention | Explicit unresolved facets, `declaration-read` states, conclusion always `not-established` | Keep aligned with private outcome semantics |
| Context-aware analyzer selection | `scan --analyzers auto` runs analyzers whose file types are present; default and explicit selection unchanged (0.1.0a3 source) | Extend as analyzers are added |
| Semantic navigation | `explore`: called-function to definition, declared-value to consumer, gate-like callers; lexical and heuristic, not a call graph | Review richer language-aware navigation |
| LLM reasoning, persistent adaptive learning, Foundry | Private-only for now | Reassess only with explicit owner approval |

This matrix records capability scope, not a certification or claim of equivalent performance. Update it alongside eligible changes.

### 0.2.1 map review

The offline map groups declared actors, implementation references, test references and direct dependencies by decision. The JSON field `intent_flows` contains existing node IDs. Follow the original edges for source locations. Missing references describe gaps in the admitted declarations only. The HTML links open each corresponding node. No runtime or model dependencies were added. Check the [release page](https://github.com/mrvltechnologies/berea-core/releases) for publication status.
