# Data flow and privacy — Berea Core

This describes the public CLI, not the MRVL website, GitHub, optional third-party tools or future commercial services.

| Stage | Data and location |
|---|---|
| Installation | Git clone and Python build/test dependencies may require network access. Inspect the source before installing. |
| Input | Selected directory; local files and metadata. The inventory records environment variable names, routes and tables. Source files may contain secrets, so use an appropriately scoped checkout. |
| Source map and advisory snapshots | HTML and JSON remain local. Reports may disclose names, labels, relationships, versions and file paths. No remote assets or snapshot downloads. |
| Regression action | Two local commits. No upload by the action. Keep runner reports and workflow logs private. |
| Engineering intent | Explicit history comparisons use local Git snapshots. Reports and optional newly created drafts can expose names of files, decision IDs, numeric limits, digests and derived questions. Local answers contain the chosen disposition and evidence reference. Keep them private. |
| Snapshot | Temporary local copy of regular files; file and aggregate limits apply. Symlinks and special files are skipped, as is .git metadata. Hard links are ordinary files. Avoid scanning live-mutating or sensitive trees. |
| Default analysis | Built-in Python analyzers read the snapshot. No account, telemetry, external service or LLM required by Core. Default working-tree mode starts no other program. |
| Question-driven investigation (development preview) | Local snapshot and bounded lexical discovery; output includes question text, candidate paths, line ranges and file digests, not source excerpts. Name exclusions are not secret detection. No model or external tool. |
| Pinned Git scan | Starts hardened local Git with transports and lazy fetch disabled. Materialised blobs are checked against object IDs; tree and commit objects are trusted as stored. |
| Optional tools | Explicit --external-tools launches installed third-party programs with a reduced environment and time limit. They are not sandboxed. They may read repository configuration or initiate connections. --allow-network selects advisory database audits; it is not a firewall. |
| Output | Console and requested local JSON/SARIF files. Reports can contain sensitive paths, identifiers and observations; inspect and redact before sharing. |
| Cleanup | Temporary directories are removed on normal context-manager exit; interruption may leave temporary files. Saved reports remain until you remove them. No secure-erasure guarantee. |

Core does not need credentials from you. Do not send private repositories, access tokens or unredacted reports to a public issue or CI artifact. To independently verify network isolation, run the installed default scanner inside an OS-level network-denied environment with synthetic inputs. Installation is a separate step and may need downloads.

The current implementation is not an operating-system sandbox. Review [SECURITY.md](../SECURITY.md), especially external tools and untrusted input. Read [scan.py](../src/berea_community/scan.py), [scan_source.py](../src/berea_community/scan_source.py) and [CLI](../src/berea_community/cli.py) to inspect the actual data flow.

The [MRVL website privacy policy](https://mrvltechnologies.com/privacy-policy/) governs website use separately.
