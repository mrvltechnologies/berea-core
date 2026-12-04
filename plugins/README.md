# plugins

Berea Core `0.1.0a1` does not load plugins. Every analyzer is part of the package and is listed in `ANALYZERS` in `src/berea_community/scan.py`.

The current, unversioned analyzer contract:

- An analyzer is a function that takes the snapshot directory and returns a dictionary with `findings` (built with `berea_community.findings.normalize_finding`), `summary`, `limitations` and `security_conclusion: "not-established"`.
- If it cannot run, for example because its inputs or tool are absent, it raises `AnalyzerUnavailable`. It must never return an empty result in that case.
- If it ran but its output cannot be trusted, it raises `AnalyzerOutputError`. The CLI reports this as an error and exits with code 3.
- It must not execute code from the scanned repository or open network connections, unless it is marked as a `network` analyzer.

To propose a new analyzer, open an issue first (see [CONTRIBUTING.md](../CONTRIBUTING.md)). A plugin-loading interface will only be added together with a permission model for it.
