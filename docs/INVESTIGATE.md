# Question-driven evidence discovery (0.1.0a2 alpha)

From a checkout containing the feature, or the 0.1.0a2 package once published:

```sh
berea-community investigate path/to/repo --question "Where is the quota enforced?; What is the quota limit?" --max-regions 6 --json-out investigation.json
```

The command uses the same local snapshot as scan. Optional --commit reads a local Git commit. No model, API key, account, network call or external analyzer is needed. It classifies question clauses and ranks matching text windows according to the kind of evidence sought. A bounded round-robin selection avoids returning the same region twice across facets.

The separate berea-community.investigation.v1 JSON report records source identity, a limited language inventory, candidate paths, line ranges, file SHA-256 digests, heuristic scores, and unresolved or candidate-located-not-validated facets. It does not contain source excerpts. Paths and questions can still be sensitive. Exit 0 means a report was produced, not that a question was answered; invalid input or failure exits 2.

The discovery stage examines at most 4,096 paths, 256 KiB per file, 16 MiB of file data and checks a six-second deadline during traversal and window processing. Snapshot creation has its existing separate limits. These are cooperative bounds, not OS resource isolation. Secret-like names and arbitrary text documents are excluded from candidate discovery; this is not secret detection and does not change what the snapshot copies. The output is a list of leads, not a semantic call graph, runtime test, security verdict or confirmed defect. The existing scan and scenario behavior is unchanged.

This is an initial public implementation of question-aware discovery, not an extraction or verification of the latest private cognitive runtime. See [parity policy](PARITY.md).
