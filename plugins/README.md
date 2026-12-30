# Community adapter SDK v1

Use `berea_community.sdk` from your own trusted process. Call `normalize_finding` with a relative path, rule ID, kind, title, subject, optional positive line number, confidence (weak, moderate or strong), engine and JSON evidence dictionary. `adapter_result(name, inputs=..., findings=..., limitations=..., partial=False)` checks record shape, identity and duplicate finding IDs. Report the actual number of examined units, including zero. Never claim clean coverage for failed or skipped work. The CLI does not load project plugins or grant executable permissions.

Run the [reference adapter](../examples/adapter.py) against synthetic names after installation.

```sh
python examples/adapter.py > ../result.json
berea-community verify-evidence ../result.json
```

The adapter emits `berea-community.adapter.v1`. The command also accepts 0.2.0 scan reports with the additive `berea-community.evidence.v1` envelope on `berea-community.scan-report.v1`. Prior alpha reports lack that envelope. Use `sdk.verify(value, expected=None)` or `verify-evidence FILE --sha256 DIGEST` with a digest delivered independently. For scans the digest covers the report without its evidence envelope. For adapters it covers the entire result. Canonical encoding uses Python JSON with sorted keys, ASCII escaping, no whitespace and no non-finite values. The CLI reads at most 32 MiB and rejects duplicate keys.

The verifier checks structure, finding IDs, counts, coverage and consistency. A writer can recompute an embedded digest. A successful verification grants no producer identity, completeness guarantee, runtime authority or release approval. Keep evidence free of credentials, sensitive excerpts and unneeded identifiers. Test positive, quiet, malformed, empty and partial examples before contributing.
