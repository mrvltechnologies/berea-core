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

## First public verification record

On 5 December 2026 the [first public verification run](https://github.com/mrvltechnologies/berea-core/actions/runs/47451633770) succeeded on GitHub's Ubuntu runner with Python 3.13, at source commit `4906883ad999ef66784d3a736c1959776cc92be3`.

- 45 tests passed (job log).
- All four synthetic scenario contracts passed.
- The workflow generated and uploaded the [synthetic-challenge-evidence artifact](https://github.com/mrvltechnologies/berea-core/actions/runs/47451633770/artifacts/15903190184) (scheduled expiry 19 December 2026; GitHub may require sign-in).
- This is observed Linux CI evidence, not broad Linux compatibility or independent human assurance. Python 3.11 and 3.12 remain unverified.

Official [Berea Trust Centre](https://mrvltechnologies.com/apps/berea/trust/).

## Signed alpha publication

On 5 December 2026 the [signed release workflow](https://github.com/mrvltechnologies/berea-core/actions/runs/47465732232) completed successfully for source commit `b4f0152a2e135b8c81362bc0fb4535155f82dfc9`.

- [GitHub prerelease v0.1.0a1](https://github.com/mrvltechnologies/berea-core/releases/tag/v0.1.0a1): wheel, source archive and SHA-256 checksums.
- [Official PyPI distribution](https://pypi.org/project/berea-community/0.1.0a1/): both distributions uploaded using Trusted Publishing. The release job confirmed the published digests match the tested artifacts and both PyPI provenance records exist.
- [GitHub build attestation](https://github.com/mrvltechnologies/berea-core/attestations/76699552).
- The annotated tag was signed and verified by Sigstore against the exact release workflow identity. This is a workflow signature, not a personal signature.
- Both installed distributions passed 45 tests each, and all four synthetic controls passed with the installed wheel.

See [release verification instructions](RELEASING.md). Signatures and attestations establish provenance, not security certification.

## Assurance status

The 0.2 series uses a [manual signed release workflow](RELEASING.md). The first published version is 0.1.0a1; 0.1.0a2 adds deterministic question-driven evidence discovery; 0.1.0a3 adds a bounded model-free `explore` command. Check the release page for publication status. Source, the signed alpha release and the official PyPI package are public. The initial documented tested environment is macOS 26 x86_64 with Python 3.13; the first Ubuntu/Python 3.13 CI run is recorded above. Other environments require separate verification. AI assisted development; the default engine is deterministic, not an LLM. No independent human audit or security certification is claimed. We will distinguish proposed, reported and independently reproduced evidence. No guarantee of vulnerability detection or safe execution on arbitrary hostile inputs.

See [known limitations](../README.md#limitations), [contribution guide](../CONTRIBUTING.md) and [license](../LICENSE).

## Second signed alpha

On 7 December 2026, the [release workflow](https://github.com/mrvltechnologies/berea-core/actions/runs/47897957778) succeeded for source `f922310ffbd0b228672e99947c0583bf1c0e8c2a`. Both installed distributions passed 53 tests each; the wheel passed four scenario contracts. The workflow verified its signed tag and checked PyPI digests and provenance records before creating the [GitHub prerelease](https://github.com/mrvltechnologies/berea-core/releases/tag/v0.1.0a2). [PyPI 0.1.0a2](https://pypi.org/project/berea-community/0.1.0a2/). This adds candidate evidence discovery, not a claim of autonomous reasoning, full private parity or independent security assurance.
