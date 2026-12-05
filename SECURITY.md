# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for an exploitable problem, and do not include credentials, customer data or private source in any report.

## Supported versions

Berea Core is a pre-release alpha. Only the latest commit on `main` receives fixes. Alpha releases do not establish a long-term support guarantee; see the release page for publication status.

## Security model

Treat any repository you scan, and any SARIF file you import, as untrusted input.

- Berea Core does not build, install or execute code from the scanned repository. A default scan starts no other program.
- The scan reads a private snapshot. Symbolic links and special files are skipped, not followed, and hard links are copied as ordinary files. File size, file count and total size are capped.
- Working-tree mode does not run Git. Pinned-commit mode (`--commit`) runs Git with system and global configuration ignored, `core.fsmonitor` off, all transports disallowed (`protocol.allow=never`), lazy fetching and replace refs off, and implicit bare repositories refused. Paths containing `.git` are not materialised, and every file's content is re-hashed against its Git object ID. Tree and commit objects are trusted as stored in the local repository.
- Berea Core's own code makes no network connection, and a default scan starts no third-party program.
- `--allow-network` is not a network control. It only selects the two analyzers whose purpose is to query advisory databases (`pip-audit`, `npm audit`). Berea Core cannot enforce network isolation for any program it starts.
- With `--external-tools`, Berea Core starts installed third-party programs. They get a minimal environment and a time limit, but **they are not sandboxed**. They may read configuration from the scanned repository. Their own behaviour, including any network use, is outside Berea Core's control.
- Built-in analyzers have no wall-clock limit. A crafted input may make a scan slow. An input that crashes an analyzer is reported as an analyzer error (exit 3), and a crash of the CLI itself exits 2. Neither can produce exit 1.
- Plugins are not loaded.

Findings are observations. A clean report is not evidence that software is secure.
