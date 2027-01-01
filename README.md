# Berea Core

**Evidence over assumptions.**

Berea Core is the open-source community edition of the Berea verification engine from MRVL Technologies. It scans a source repository on your own machine with deterministic analyzers and writes an evidence report. The report records what was read, which analyzers ran, which could not run and why, and every observation with its location and confidence.

> **0.2.0 source candidate.** For the six new workflows, use a reviewed 0.2.0 checkout or verified distribution. Signed alpha packages predate these additions. Check the [release page](https://github.com/mrvltechnologies/berea-core/releases) and [release verification guide](docs/RELEASING.md) for published artifacts and provenance. Interfaces, rule identifiers and the report format may change.

Berea Core needs no account, licence key, MRVL service or network connection. It does not build, install or execute code from the repository it scans. A default scan starts no other program at all.

## Verify Berea yourself

[Website Trust Centre](https://mrvltechnologies.com/apps/berea/trust/) · [Trust and transparency](docs/TRUST.md) · [Data flow and privacy](docs/PRIVACY.md) · [The Berea Challenge](examples/CHALLENGE.md) · [Public verification runs](https://github.com/mrvltechnologies/berea-core/actions)

Review the source, run the four synthetic controls and inspect the resulting reports before scanning private code. Public test logs are not an independent audit. See the trust page for current assurance status.

## What it does today

**[Core 0.2.0 guide](docs/COMMUNITY_0_2.md).** The [engineering intent tools](docs/INTENT.md) reconstruct candidate rules, compare decisions with source and test references, and track review needs across local Git revisions. The signed `0.1.0a3` package predates this change.

| Task | Command |
|---|---|
| Check prerequisites | `berea-community doctor .` |
| Review local intent and obligations | `berea-community constitution . --require tests` |
| Match pinned dependencies offline | `berea-community scan . --advisories ../snapshot.json` |
| Export a navigable source map | `berea-community map . --html-out ../map.html --json-out ../map.json` |
| Check a scan or [adapter](plugins/README.md) result | `berea-community verify-evidence ../scan.json` |
| Gate a change locally or in [GitHub Actions](examples/pull-request.yml) | `berea-community diff . --since HEAD~1 --commit HEAD` |

- **Built-in analyzers** (pure Python, always run):

  | Analyzer | Reads | Examples of what it reports |
  |---|---|---|
  | `postgres-policy` | `*.sql` migrations, `supabase/config.toml` | Tables without row level security; always-true write policies; `SECURITY DEFINER` functions without a pinned `search_path` or an `EXECUTE` revocation; write grants to `anon`/`public` |
  | `android-manifest` | `AndroidManifest.xml`, network security config | Debuggable builds; backup and cleartext traffic allowed; components exported without a permission |
  | `ios-config` | `Info.plist`, `.entitlements`, XcodeGen `project.yml` | App Transport Security exceptions; debugger entitlements; wildcard keychain groups; secret-like plist keys |
  | `swift-source` | `*.swift` | Unverified StoreKit payloads; credentials in `UserDefaults`; unevaluated server trust; secret-shaped literals; swallowed errors |
  | `next-headers` | `next.config.*`, middleware, `vercel.json`, `public/_headers` | Undeclared security response headers; `unsafe-eval`/`unsafe-inline` in a CSP |

  For the full rule list, see [docs/ANALYZERS.md](docs/ANALYZERS.md).
- **Optional third-party analyzers (not sandboxed).** These run only with `--external-tools`, and only if installed on `PATH`: `shellcheck`, `yamllint`, `ruff`, `pyright` and `actionlint`. With `--external-tools --allow-network`, `pip-audit` and `npm audit` also run; they contact public advisory databases. None of these tools is bundled. Each is a separate program under its own licence.
- **Pinned scans.** `--commit REF` reads one commit straight from the local Git object database (replace refs ignored), and every file's content is checked against its object ID. Tree and commit objects are trusted as stored, so the result is attributable to that commit *according to the local repository*. Pass the repository's top-level directory.
- **Repository inventory.** The report counts files by language and lists HTTP routes (Python decorator frameworks and the Next.js app router), SQL tables and environment variable *names*.
- **SARIF.** You can write findings as SARIF 2.1.0 (`--sarif-out`) or normalise SARIF from another tool (`import-sarif`).
- **Scenario contracts.** A scenario is a JSON file that names a target directory and the findings that must and must not appear. See [scenarios/](scenarios/).

Every finding carries `security_conclusion: "not-established"`. A finding is an observation to verify, not proof of a vulnerability. No finding means only that these rules did not match.

## Question-driven evidence discovery (alpha)

Version `0.1.0a2` adds a local `investigate` command for locating candidate source regions against a question. It reports bounded coverage and unresolved facets, not confirmed answers or defects. See [investigation guide](docs/INVESTIGATE.md) and [community parity policy](docs/PARITY.md). This feature is not included in `0.1.0a1`. Available in the signed `0.1.0a2` alpha.

Version `0.1.0a3` adds `explore`, a bounded model-free explorer with run-scoped working memory that follows declared values to their consumers and calls to their definitions, contrast and concept aware facets, and `scan --analyzers auto`. Reports hold paths, line ranges and hashes, never source excerpts, and never claim an answer.

## Install Core 0.2.0 from the reviewed source

From the checkout root, use a virtual environment outside the tree.

```sh
python3 -m venv ../core-env
../core-env/bin/python -m pip install .
../core-env/bin/berea-community --version
```

### Previous signed alpha

The latest signed alpha, `0.1.0a3`, is available on [PyPI](https://pypi.org/project/berea-community/0.1.0a3/) and [GitHub Releases](https://github.com/mrvltechnologies/berea-core/releases/tag/v0.1.0a3); the previous signed alpha `0.1.0a2` remains available. The `0.1.0a2` release workflow [passed 53 tests per installed distribution](https://github.com/mrvltechnologies/berea-core/actions/runs/47897957778); the `0.1.0a3` release run is [47905409845](https://github.com/mrvltechnologies/berea-core/actions/runs/47905409845). The [release workflow](https://github.com/mrvltechnologies/berea-core/actions/runs/47897957778) passed 53 tests on each installed distribution and all four synthetic controls with the wheel.

```sh
python3 -m venv .venv
.venv/bin/pip install berea-community==0.1.0a3
.venv/bin/berea-community --version
```

Inspect the [signed tag, digests and attestations](docs/RELEASING.md). To inspect the source or run the synthetic scenarios, use the checkout installation below.

Tested on macOS 26 (x86_64) with CPython 3.13 and Git 2.50. The package requires Python 3.11 or newer and has no runtime dependencies. The first [Ubuntu/Python 3.13 public CI run](https://github.com/mrvltechnologies/berea-core/actions/runs/47451633770) passed 45 tests and all four synthetic scenario contracts. Broader platform support and other Python versions remain unverified.

```sh
git clone https://github.com/mrvltechnologies/berea-core.git
cd berea-core
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/berea-community --version
```

To run the tests: `.venv/bin/pip install '.[test]' && .venv/bin/python -m pytest`.

## Use

```sh
# Scan a directory. Exits 0 unless an analyzer failed.
berea-community scan path/to/repo

# Exit 1 on any finding of at least moderate confidence, and save JSON and SARIF.
berea-community scan path/to/repo --fail-on moderate --json-out report.json --sarif-out report.sarif

# Scan one commit instead of the working tree.
berea-community scan path/to/repo --commit HEAD

# Also run any installed third-party tools.
berea-community scan path/to/repo --external-tools

# List every analyzer and whether it can run here.
berea-community analyzers

# Check a scenario contract. Exits 1 if any expectation fails.
berea-community scenario scenarios/postgres-open-policy/scenario.json
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Completed |
| `1` | A finding is at or above `--fail-on`, or a scenario check failed |
| `2` | Invalid input, or the scan could not be performed |
| `3` | A scan analyzer failed, or a diff lacks sufficient coverage. |

## How the scan is bounded

- **Private snapshot.** The scan reads a private copy of the source. Working-tree mode copies regular files only. Symbolic links, special files, the `.git` directory and files over 20 MB are recorded as skipped and not followed. The snapshot is capped at 200,000 files and 1 GB. A hard link is an ordinary file and is copied, so do not scan a directory that hard-links to files you would not want in a report.
- **Git.** Working-tree mode does not run Git; HEAD is read from `.git` files. Pinned-commit mode runs Git with system and global configuration ignored, `core.fsmonitor` off, every transport disallowed, lazy fetching off, implicit bare repositories refused, and paths containing `.git` dropped from the snapshot. The tests check that a hostile `.git/config` (fsmonitor, filters, a promisor remote with `core.sshCommand`) does not execute anything in either mode.
- **Third-party tools are opt-in.** By default no third-party program runs and no network connection is made. When enabled, third-party tools get a minimal environment (no credentials from your shell) and a time limit (`--tool-timeout`, default 300 seconds). File names are passed as `./path`, so they can't be read as options. `npm audit` runs in a fresh directory holding only `package.json` and `package-lock.json`, so a repository `.npmrc` is not used, and it is pinned to the public npm registry. Berea does not sandbox these tools, and a tool may read configuration files from the scanned repository. **There is no network isolation for them:** `--allow-network` only decides whether Berea runs the two advisory-database audits. It does not stop any other enabled tool from making its own connections, for example to download components on first use. Review a tool before enabling it on an untrusted repository, and use OS-level network controls if you need isolation.
- **No time limit on built-in analyzers.** Built-in analyzers have no wall-clock limit.

## Limitations

- Static analysis only. No repository code is built or run, so runtime behaviour is not observed.
- Built-in analyzers are based on patterns and models, with no whole-program control or data flow. Each one records its own limitations in the report.
- No built-in analyzer covers Python, TypeScript or JavaScript application logic. Use the optional third-party tools for those.
- The [adapter SDK v1](plugins/README.md) accepts data from caller-owned adapters. Core never auto-loads repository plugins.
- Results are not a certification, an audit, or an assurance that software is secure.

## Repository layout

| Directory | Contents |
|---|---|
| `src/berea_community/` | The engine and CLI |
| `scenarios/` | Synthetic scenario contracts with positive and negative controls |
| `tests/` | Tests for the public distribution |
| `docs/` | Analyzer reference and roadmap |
| `plugins/`, `examples/` | Extension notes and usage examples |

## Contributing, security and licence

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Berea Core is licensed under the [Apache License 2.0](LICENSE); see also [NOTICE](NOTICE). Optional commercial Berea services are separate from this repository, and none is required to use it.

## Engineering constitution

Read the [twelve public obligations](docs/CONSTITUTION.md). Run `berea-community constitution .` for a local evidence review. No account or network is needed.

### Try the unreleased intent review locally

Run `berea-community map . --html-out ../map.html --json-out ../map.json` on a checkout with [engineering intent](docs/INTENT.md). Add a line like `- Driver -> EI-001` to `docs/ACTORS.md` to link a named role to an existing decision. Review the linked implementation and tests in the HTML, or inspect `intent_flows[].missing_references` in JSON. A link only means that a reference exists. Contributions with small synthetic examples of missing or incorrect links are welcome.
