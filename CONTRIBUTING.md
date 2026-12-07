# Contributing to Berea Core

Community contributions should improve reproducibility, portability or verification quality. Proposed contributions include language/framework adapters, explicit scenario assertions, synthetic fixtures, documentation and bug fixes.

Open an issue describing the problem and a minimal reproducible example before proposing substantial changes. For a pull request, describe expected behaviour, actual behaviour, evidence, tests and limitations. A successful command or an AI-generated statement is not by itself proof of a software outcome.

Use original or properly licensed material. Confirm that you have the right to submit it under the repository licence. Do not include customer data, private repositories, credentials, personal information or unpublished vulnerability details. Use synthetic fixtures; avoid live infrastructure, paid services and unnecessary network access in tests. Document dependencies and their licences. Do not add telemetry or remote execution as an implicit requirement.

New plugins are untrusted until reviewed and tested; submitting a plugin does not grant it permission to access files, credentials, networks or execute arbitrary commands. Keep changes narrow and tests repeatable. The extension API is not stable until a versioned interface is published.

## Community parity

For changes derived from private development, follow [the community parity policy](docs/PARITY.md). Record capability scope, public verification and release status. Do not include private source, product evidence, provider credentials or proprietary state.
