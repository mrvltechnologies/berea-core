# tests

```sh
python3 -m venv .venv
.venv/bin/pip install '.[test]'
.venv/bin/python -m pytest
```

The tests use only synthetic fixtures created under pytest's temporary directory and the projects in `../scenarios`. They do not need network access, credentials or any third-party analyzer. Third-party tools are simulated with small shell scripts. The network test patches Python sockets. Git subprocess egress is tested separately with marker-file traps.

The tests cover:
- the analyzers' behaviour
- scenario positive and negative controls
- CLI exit codes and SARIF round-trips
- no network access during a default scan
- no programs launched at all in a default scan
- symbolic links not followed
- a hostile Git configuration (fsmonitor, filters, a promisor remote with `core.sshCommand`, an embedded bare repository) unable to execute commands in either mode
- crafted commits whose paths contain `.git`
- file names that look like options
- the pinned npm registry and an npm audit run that excludes the repository's `.npmrc`
- replace refs ignored and tampered blobs detected in pinned scans
- requirements files that contain pip options
- crafted input that crashes Python's parser
- size and count limits
- the minimal environment and time limit given to third-party tools
- independence from any non-standard-library module

The tests need Git on `PATH`.
