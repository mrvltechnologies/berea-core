# src

`berea_community/` is the Berea Core engine and command-line interface. It depends only on the Python standard library.

| Module | Role |
|---|---|
| `cli.py` | `berea-community` command |
| `scan.py` | Snapshot, analyzer orchestration and the evidence report |
| `scan_source.py` | Working-tree and pinned-commit source resolution |
| `scenario.py` | Scenario contracts |
| `findings.py` | Finding normalisation and stable identifiers |
| `sarif.py`, `sarif_writer.py` | SARIF 2.1.0 import and export |
| `postgres_policy_review.py`, `android_manifest_review.py`, `ios_config_review.py`, `swift_source_review.py`, `web_header_review.py` | Built-in analyzers |
| `specialist_analyzers.py` | Adapters for optional third-party tools |
| `system_graph.py`, `language_discovery.py`, `framework_discovery.py` | Repository inventory |
