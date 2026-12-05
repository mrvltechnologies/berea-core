# Trust and transparency

**Evidence over assumptions.** Last reviewed: 5 December 2026.

Berea Core is the public, Apache-2.0 community edition from MRVL Technologies Ltd (England, company number 17155180). Verify the [Companies House record](https://find-and-update.company-information.service.gov.uk/company/17155180), [official company site](https://mrvltechnologies.com/company), and [GitHub organisation](https://github.com/mrvltechnologies).

## Our commitment

- Use Core without an account, payment card, API key or MRVL service.
- Inspect the source, license, history, tests and limitations before installing.
- Default scans are local, deterministic static analysis; no model is called.
- Optional commercial services are separate. Core's Apache-2.0 licence grants continuing rights to the published code subject to its terms.
- We welcome reproducible criticism and contributions. We do not claim a clean scan proves security.

## Verify rather than rely on our statements

1. Review [data flow and privacy](PRIVACY.md) and [security policy](../SECURITY.md).
2. Read the [analyzer implementation](../src/berea_community/) and [tests](../tests/).
3. Run the [Berea Challenge](../examples/CHALLENGE.md) against synthetic fixtures.
4. Inspect [public verification runs](https://github.com/mrvltechnologies/berea-core/actions). Match the run's exact commit and environment to any claim. CI is maintainer-configured evidence, not an independent audit.
5. Report reproducible false positives and missed findings through [issues](https://github.com/mrvltechnologies/berea-core/issues). Send exploitable vulnerabilities privately through GitHub's Security tab.

## Assurance status

This is a pre-release alpha (0.1.0a1). Source is public; there is no tagged release or official PyPI package at the time of this review. The initial documented tested environment is macOS 26 x86_64 with Python 3.13; additional compatibility claims require successful public runs and review. AI assisted development; the default engine is deterministic, not an LLM. No independent human audit, security certification, signed release or package provenance attestation has been completed. We will distinguish proposed, reported and independently reproduced evidence. No guarantee of vulnerability detection or safe execution on arbitrary hostile inputs.

See [known limitations](../README.md#limitations), [contribution guide](../CONTRIBUTING.md) and [license](../LICENSE).
