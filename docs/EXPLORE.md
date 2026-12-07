# Bounded exploration (unreleased, prepared as 0.1.0a3)

```
berea-community explore PATH --question "what is the free limit; is it enforced when opening a tool" [--max-actions 6] [--commit SHA]
```

Reads up to `--max-actions` regions of an admitted snapshot, each chosen by the evidence it can add: what a question facet needs (a value, an enforcement point, intent, expected behaviour, state handling) against what a region offers, plus links from code already read (declared value to consumer, call to definition). No region is read twice.

Local only: no model, network, API key or third-party tool. Output (`berea-community.exploration.v1`) lists paths, line ranges, file hashes, why each region was chosen and per-facet status; it contains no source excerpts. `declaration-read` means a read region declares a matching name, nothing more. The conclusion is always `not-established`: a region read is a lead, not a finding. Classification is heuristic and lexical, not a call graph.
