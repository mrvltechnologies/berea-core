# Community parity policy

Community development proceeds alongside the private engine, not after it. Parity means shared, eligible capabilities and compatible evidence semantics, not identical editions or a promise of identical results.

For every private change, assess the public impact in the same development cycle:
1. Classify it as eligible, needs adaptation/review, or private-only, with a reason.
2. For eligible fixes and features, prepare a reviewed community patch and tests, or record an explicit tracked deferral with an owner and next review point.
3. Preserve local-first, standard-library-only default operation, explicit third-party/network opt-ins, evidence provenance and honest coverage limits.
4. Review the complete public dependency closure, license, privacy and security boundaries. Never mirror private repositories, application source/evidence, credentials, provider policies or proprietary learning state.
5. Verify the public patch before merging and publish versioned packages through the existing signed release process. Record the released version separately from repository main.

A private development handoff should include the public disposition, patch/issue reference, verification status and release status. A community PR should state what is shared or adapted and what remains absent. A missing source revision is a blocker to claiming implementation parity, not a reason to silently mark it complete.

## Current capability matrix

| Capability | Community status | Next action |
|---|---|---|
| Repository orientation | Existing scan inventory; bounded investigation inventory added in proposed update | Reconcile with reviewed private orientation |
| Evidence prioritisation | Initial question-dependent lexical candidate discovery | Compare exact private implementation when available |
| Run-scoped memory | Candidate-region deduplication only | Review eligible working-memory and navigation extraction |
| Coverage and abstention | Explicit unresolved facets and unvalidated candidates | Align outcome semantics with reviewed private engine |
| Context-aware analyzer selection | Not yet implemented; existing scan defaults unchanged | Review eligibility rules and preserve explicit selection |
| Semantic navigation | Not yet implemented; lexical candidates are not a call graph | Review bounded language-aware navigation |
| LLM reasoning, persistent adaptive learning, Foundry | Private-only for now | Reassess only with explicit owner approval |

This matrix records capability scope, not a certification or claim of equivalent performance. Update it alongside eligible changes.
